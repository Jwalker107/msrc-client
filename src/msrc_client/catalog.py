"""Microsoft Update Catalog scraper: search results, update details, download files.

The Catalog has no documented API. The three pages used here, and the way they
behaved on 2026-12-12, are described in reference/update-catalog.md:

    GET  Search.aspx?q={query}&p={page}      25 results per page, p is zero-based
    GET  ScopedViewInline.aspx?updateid={id} human-readable details
    POST DownloadDialog.aspx                 updateIDs=[{"size":0,"languages":"","uidInfo":id,"updateID":id}]
                                             returns JavaScript with url / digest (base64 SHA1) /
                                             sha256 (base64) / fileName per file
"""
from __future__ import annotations

import base64
import html
import json
import logging
import re
from typing import Any, Optional

from .http import HttpClient, HttpError

log = logging.getLogger("msrc_client.catalog")

CATALOG_BASE_URL = "https://www.catalog.update.microsoft.com"
# The catalog serves an error page to clients it does not recognise as a browser.
CATALOG_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"
)
PAGE_SIZE = 25
TTL_SEARCH = 3600
TTL_DETAILS = 24 * 3600

_ROW_RE = re.compile(r'<tr id="([0-9a-fA-F-]{36})_R\d+"(.*?)</tr>', re.S)
_CELL_RE = re.compile(r"<td[^>]*>(.*?)</td>", re.S)
_TAG_RE = re.compile(r"<[^>]+>")
_WS_RE = re.compile(r"\s+")
_DURATION_RE = re.compile(r'ctl00_catalogBody_searchDuration"[^>]*>\s*(\d+)\s*-\s*(\d+)\s*of\s*(\d+)\s*\(page\s*(\d+)\s*of\s*(\d+)\)')
_ORIG_SIZE_RE = re.compile(r'id="([0-9a-fA-F-]{36})_originalSize">\s*(\d+)\s*<')
_DL_FILE_RE = re.compile(r"downloadInformation\[(\d+)\]\.files\[(\d+)\]\.(\w+)\s*=\s*'((?:[^'\\]|\\.)*)'")
_DL_INFO_RE = re.compile(r"downloadInformation\[(\d+)\]\.(\w+)\s*=\s*'((?:[^'\\]|\\.)*)'")
_KB_IN_TITLE_RE = re.compile(r"\(KB(\d{6,8})\)", re.I)
_ARCH_RE = re.compile(r"\b(x64|x86|arm64|amd64|ia64|32-bit|64-bit)\b", re.I)


def _clean(fragment: str) -> str:
    return _WS_RE.sub(" ", html.unescape(_TAG_RE.sub(" ", fragment))).strip()


def _js_unescape(s: str) -> str:
    try:
        return json.loads('"' + s.replace('"', '\\"') + '"')
    except ValueError:
        return s


def b64_to_hex(value: str) -> Optional[str]:
    try:
        return base64.b64decode(value).hex()
    except Exception:
        return None


def arch_of(title: str) -> str:
    m = _ARCH_RE.search(title)
    if not m:
        return ""
    a = m.group(1).lower()
    return {"amd64": "x64", "64-bit": "x64", "32-bit": "x86"}.get(a, a)


class UpdateCatalog:
    def __init__(self, http: HttpClient, base_url: str = CATALOG_BASE_URL):
        self.http = http
        self.base_url = base_url.rstrip("/")
        self._headers = {"User-Agent": CATALOG_USER_AGENT, "Accept": "text/html,application/xhtml+xml"}

    # -- search -------------------------------------------------------------
    def search_page(self, query: str, page: int = 0) -> dict[str, Any]:
        resp = self.http.get(f"{self.base_url}/Search.aspx", params={"q": query, "p": page},
                             headers=self._headers, cache_ttl=TTL_SEARCH)
        return self.parse_search(resp.text(), page=page)

    @staticmethod
    def parse_search(page_html: str, page: int = 0) -> dict[str, Any]:
        sizes = {uid: int(n) for uid, n in _ORIG_SIZE_RE.findall(page_html)}
        rows = []
        for uid, body in _ROW_RE.findall(page_html):
            cells = [_clean(c) for c in _CELL_RE.findall(body)]
            if len(cells) < 7:
                continue
            title = cells[1]
            rows.append({
                "update_id": uid.lower(), "title": title, "products": cells[2], "classification": cells[3],
                "last_updated": cells[4], "version": cells[5], "size": cells[6].split(" ")[0] + (" " + cells[6].split(" ")[1] if " " in cells[6] else ""),
                "size_bytes": sizes.get(uid), "kb": (_KB_IN_TITLE_RE.search(title) or [None, None])[1],
                "architecture": arch_of(title),
            })
        m = _DURATION_RE.search(page_html)
        total = int(m.group(3)) if m else len(rows)
        pages = int(m.group(5)) if m else (1 if rows else 0)
        return {"page": page, "pages": pages, "total": total, "results": rows,
                "no_results": "ctl00_catalogBody_noResults" in page_html}

    def search(self, query: str, *, max_pages: int = 10) -> list[dict[str, Any]]:
        """All result rows for ``query`` across pages (bounded by ``max_pages``)."""
        first = self.search_page(query, 0)
        rows = list(first["results"])
        for p in range(1, min(first["pages"], max_pages)):
            rows.extend(self.search_page(query, p)["results"])
        if first["pages"] > max_pages:
            log.warning("catalog search %r has %d pages; only %d fetched", query, first["pages"], max_pages)
        return rows

    # -- details --------------------------------------------------------------
    def details(self, update_id: str) -> dict[str, Any]:
        resp = self.http.get(f"{self.base_url}/ScopedViewInline.aspx", params={"updateid": update_id},
                             headers=self._headers, cache_ttl=TTL_DETAILS)
        d = self.parse_details(resp.text())
        d.setdefault("update_id", update_id.lower())
        return d

    @staticmethod
    def parse_details(page_html: str) -> dict[str, Any]:
        def by_id(el_id: str) -> str:
            m = re.search(r'id="' + re.escape(el_id) + r'"[^>]*>(.*?)</(?:span|div|a)>', page_html, re.S)
            return _clean(m.group(1)) if m else ""

        def after_label(label_id: str) -> str:
            # text between the label span and the end of its enclosing div
            m = re.search(r'id="' + re.escape(label_id) + r'"[^>]*>.*?</span>(.*?)</div>', page_html, re.S)
            return _clean(m.group(1)) if m else ""

        def list_in(el_id: str) -> list[str]:
            m = re.search(r'id="' + re.escape(el_id) + r'"[^>]*>(.*?)</div>\s*</div>', page_html, re.S)
            if not m:
                return []
            items = [_clean(x) for x in re.split(r"<div[^>]*>|<a[^>]*>", m.group(1))]
            return [i for i in items if i]

        d: dict[str, Any] = {
            "update_id": by_id("ScopedViewHandler_UpdateID").lower(),
            "title": by_id("titleDiv"),
            "last_modified": by_id("ScopedViewHandler_date"),
            "size": by_id("ScopedViewHandler_size"),
            "description": by_id("ScopedViewHandler_desc"),
            "architecture": after_label("ScopedViewHandler_labelArchitecture_Separator"),
            "classification": after_label("ScopedViewHandler_labelClassification_Separator"),
            "supported_products": after_label("ScopedViewHandler_labelSupportedProducts_Separator"),
            "supported_languages": after_label("ScopedViewHandler_labelSupportedLanguages_Separator"),
            "msrc_number": after_label("ScopedViewHandler_labelSecurityBulliten_Separator"),
            "msrc_severity": by_id("ScopedViewHandler_msrcSeverity"),
            "kb_articles": [k for k in re.split(r"[,\s]+", after_label("ScopedViewHandler_labelKBArticle_Separator")) if k],
            "more_information": after_label("ScopedViewHandler_labelMoreInfo_Separator"),
            "support_url": after_label("ScopedViewHandler_labelSupportUrl_Separator"),
            "restart_behavior": by_id("ScopedViewHandler_rebootBehavior"),
            "may_request_user_input": by_id("ScopedViewHandler_userInput"),
            "must_be_installed_exclusively": by_id("ScopedViewHandler_installationImpact"),
            "requires_network_connectivity": by_id("ScopedViewHandler_connectivity"),
            "uninstall_notes": after_label("ScopedViewHandler_labelUninstallNotes_Separator"),
            "uninstall_steps": after_label("ScopedViewHandler_labelUninstallSteps_Separator"),
            "superseded_by": list_in("supersededbyInfo"),
            "supersedes": list_in("supersedesInfo"),
        }
        for k in ("more_information", "support_url"):
            urls = re.findall(r"https?://\S+", d[k])
            d[k] = urls[0] if urls else d[k]
        return d

    # -- download files -------------------------------------------------------
    def download_files(self, update_id: str) -> list[dict[str, Any]]:
        payload = json.dumps([{"size": 0, "languages": "", "uidInfo": update_id, "updateID": update_id}])
        data = {"updateIDs": payload, "updateIDsBlockedForImport": "", "wsusApiPresent": "", "contentImport": "",
                "sku": "", "serverName": "", "ssl": "", "portNumber": "", "version": ""}
        resp = self.http.post(f"{self.base_url}/DownloadDialog.aspx", data, headers=self._headers)
        files = self.parse_download_dialog(resp.text())
        if not files:
            raise HttpError(f"DownloadDialog returned no files for update {update_id}", url=resp.url, body=resp.body)
        return files

    @staticmethod
    def parse_download_dialog(page_html: str) -> list[dict[str, Any]]:
        infos: dict[str, dict[str, str]] = {}
        for idx, key, val in _DL_INFO_RE.findall(page_html):
            infos.setdefault(idx, {})[key] = _js_unescape(val)
        files: dict[tuple[str, str], dict[str, str]] = {}
        for idx, fidx, key, val in _DL_FILE_RE.findall(page_html):
            files.setdefault((idx, fidx), {})[key] = _js_unescape(val)
        out: list[dict[str, Any]] = []
        for (idx, fidx), f in sorted(files.items(), key=lambda kv: (int(kv[0][0]), int(kv[0][1]))):
            url = f.get("url", "")
            name = f.get("fileName") or url.rsplit("/", 1)[-1]
            sha1 = b64_to_hex(f["digest"]) if f.get("digest") else None
            sha256 = b64_to_hex(f["sha256"]) if f.get("sha256") else None
            # The catalog embeds the SHA1 in the file name; use it as a cross-check.
            m = re.search(r"_([0-9a-f]{40})\.", name, re.I)
            out.append({
                "update_id": infos.get(idx, {}).get("updateID", "").lower(), "title": infos.get(idx, {}).get("enTitle", ""),
                "file_name": name, "url": url, "sha1": sha1, "sha256": sha256,
                "sha1_in_file_name": m.group(1).lower() if m else None,
                "sha1_matches_file_name": (m.group(1).lower() == sha1) if (m and sha1) else None,
                "architectures": f.get("architectures", ""), "languages": f.get("languages", ""),
            })
        # The catalog ships prerequisite packages (SSU / checkpoint cumulative updates) alongside
        # the update itself; flag the file whose name carries the update's own KB as primary.
        for f in out:
            title_kb = (_KB_IN_TITLE_RE.search(f["title"]) or [None, None])[1]
            name_kb = (re.search(r"kb(\d{6,8})", f["file_name"], re.I) or [None, None])[1]
            f["is_primary"] = bool(title_kb and name_kb and title_kb == name_kb) if (title_kb and name_kb) else None
        out.sort(key=lambda f: (f["is_primary"] is not True, f["file_name"]))
        return out

    # -- convenience ------------------------------------------------------------
    def resolve(self, query: str, *, arch: Optional[str] = None, product: Optional[str] = None,
                classification: Optional[str] = None, title: Optional[str] = None, max_results: int = 25,
                max_pages: int = 10, include_details: bool = True) -> list[dict[str, Any]]:
        """Search, filter, then attach files (and optionally details) to each hit."""
        rows = self.search(query, max_pages=max_pages)
        rows = filter_rows(rows, arch=arch, product=product, classification=classification, title=title)
        out = []
        for row in rows[:max_results]:
            entry = dict(row)
            try:
                entry["files"] = self.download_files(row["update_id"])
            except HttpError as exc:
                entry["files"] = []
                entry["error"] = str(exc)
            if include_details:
                try:
                    det = self.details(row["update_id"])
                    for k in ("description", "msrc_severity", "kb_articles", "support_url", "restart_behavior",
                              "superseded_by", "supersedes", "supported_products", "supported_languages",
                              "may_request_user_input", "requires_network_connectivity"):
                        entry[k] = det.get(k)
                except HttpError as exc:
                    entry["details_error"] = str(exc)
            out.append(entry)
        if len(rows) > max_results:
            log.warning("%d catalog results matched; only the first %d resolved (raise --max)", len(rows), max_results)
        return out


def filter_rows(rows: list[dict[str, Any]], *, arch: Optional[str] = None, product: Optional[str] = None,
                classification: Optional[str] = None, title: Optional[str] = None) -> list[dict[str, Any]]:
    def ok(r: dict[str, Any]) -> bool:
        if arch and r.get("architecture", "") != arch.lower() and not re.search(re.escape(arch), r["title"], re.I):
            return False
        if product and not re.search(product, r.get("products", ""), re.I):
            return False
        if classification and not re.search(classification, r.get("classification", ""), re.I):
            return False
        if title and not re.search(title, r.get("title", ""), re.I):
            return False
        return True
    return [r for r in rows if ok(r)]
