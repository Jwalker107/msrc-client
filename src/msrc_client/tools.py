"""The five LLM-facing tools, shaped for small outputs.

This module is the single implementation behind every tool surface:

* the MCP server (``mcp_server.py``), for Claude Code, Claude Desktop, Codex, Cursor and
  any other MCP host;
* the Claude API Tool Runner adapter (``claude_tools.py``), for your own applications;
* the ``msrc find-fix`` / ``msrc tool`` CLI commands and the plugin slash commands.

Each tool returns a plain ``dict`` that is already compact: product IDs are collapsed
into product lines, lists are capped and report ``truncated``, nulls are dropped, and
static reference text (exit codes, install notes) lives in the tool description rather
than in every result. ``TOOL_SPECS`` carries the names, descriptions and JSON schemas so
all adapters expose exactly the same contract.
"""
from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Optional

from .api import MsrcApi, classify_key, parse_user_date, sort_document_ids
from .catalog import UpdateCatalog
from .cvrf import SEVERITY_ORDER, CvrfDocument, Vulnerability, normalize_kb
from .http import DiskCache, HttpClient, HttpError, default_cache_dir
from .install import install_command
from .verify import hash_url, head_check, verify_file_entry

log = logging.getLogger("msrc_client.tools")

_ARCH_SUFFIX = re.compile(r"\s+for\s+(x64|ARM64|32-bit|Itanium)(?:-based)?\s+Systems", re.I)
_CORE = re.compile(r"\s*\(Server Core installation\)", re.I)
_LEADING_DATE = re.compile(r"^(\d{4})-(\d{2})\b")
_ARCH_LABEL = {"32-bit": "x86"}


# -- shaping helpers -----------------------------------------------------------
def collapse_products(names: list[str]) -> list[str]:
    """['Windows 11 Version 24H2 for x64-based Systems', '... for ARM64-based Systems',
    'Windows Server 2022', 'Windows Server 2022 (Server Core installation)']
    -> ['Windows 11 Version 24H2 (ARM64, x64)', 'Windows Server 2022 (incl. Server Core)']"""
    groups: dict[str, dict[str, Any]] = {}
    for name in names:
        core = bool(_CORE.search(name))
        base = _CORE.sub("", name)
        m = _ARCH_SUFFIX.search(base)
        arch = _ARCH_LABEL.get(m.group(1), m.group(1)) if m else None
        base = _ARCH_SUFFIX.sub("", base).strip()
        g = groups.setdefault(base, {"archs": set(), "core": False, "plain": False})
        if arch:
            g["archs"].add(arch)
        if core:
            g["core"] = True
        else:
            g["plain"] = True
    out = []
    for base, g in groups.items():
        label = base
        if g["archs"]:
            label += " (" + ", ".join(sorted(g["archs"], key=str.lower)) + ")"
        if g["core"] and g["plain"]:
            label += " (incl. Server Core)"
        elif g["core"]:
            label += " (Server Core)"
        out.append(label)
    return sorted(out, key=str.lower)


def _drop_empty(d: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in d.items() if v not in (None, "", [], {})}


def _cap(items: list[Any], limit: int) -> tuple[list[Any], int]:
    return items[:limit], max(0, len(items) - limit)


def _severity_rank(s: str) -> int:
    return SEVERITY_ORDER.get((s or "").lower(), 0)


def _newest_title(titles: list[str]) -> Optional[str]:
    dated = [(m.group(0), t) for t in titles for m in [_LEADING_DATE.match(t)] if m]
    if not dated:
        return titles[0] if titles else None
    return max(dated)[1]


def _vuln_row(v: Vulnerability, doc_id: str, kb_limit: int = 6) -> dict[str, Any]:
    kbs, more = _cap(v.kbs(), kb_limit)
    return _drop_empty({
        "cve": v.cve, "document_id": doc_id, "severity": v.max_severity, "impact": ", ".join(v.impacts),
        "score": v.max_base_score, "exploited": v.exploit_status.get("exploited"),
        "publicly_disclosed": v.exploit_status.get("publicly_disclosed"),
        "kbs": kbs + ([f"+{more} more"] if more else []), "tag": ", ".join(v.tags), "title": v.title,
    })


# -- the tools -----------------------------------------------------------------
class MsrcTools:
    """Tool implementations over the shared API, CVRF and catalog layers."""

    def __init__(self, api: MsrcApi, catalog: UpdateCatalog, http: HttpClient):
        self.api = api
        self.catalog = catalog
        self.http = http
        self._docs: dict[str, CvrfDocument] = {}

    @classmethod
    def default(cls, *, cache_dir: Optional[str] = None, no_cache: bool = False, timeout: float = 60.0,
                retries: int = 4) -> "MsrcTools":
        cache = None if no_cache else DiskCache(Path(cache_dir) if cache_dir else default_cache_dir())
        http = HttpClient(timeout=timeout, retries=retries, cache=cache)
        return cls(MsrcApi(http), UpdateCatalog(http), http)

    # -- shared plumbing --------------------------------------------------------
    def document(self, doc_id: str) -> CvrfDocument:
        if doc_id not in self._docs:
            self._docs[doc_id] = CvrfDocument(self.api.cvrf(doc_id, "json"))
        return self._docs[doc_id]

    def _documents_for(self, document: Optional[str], *, cve: Optional[str] = None, since: Optional[str] = None,
                       recent: int = 1) -> list[str]:
        if document:
            kind = classify_key(document)
            if kind == "document":
                return [document]
            if kind in ("cve", "year"):
                return self.api.resolve_document_ids(document)
            raise ValueError(f"document must be an ID like 2025-Nov, a CVE or a year; got {document!r}")
        if cve:
            ids = self.api.resolve_document_ids(cve)
            if not ids:
                raise ValueError(f"{cve} is not referenced by any MSRC document")
            return ids
        if since:
            rows = self.api.list_updates(since=parse_user_date(since))
            return sort_document_ids([r["ID"] for r in rows if r.get("ID")])
        return self.api.recent_document_ids(recent) if recent > 0 else []

    def _document_from_catalog(self, kb: str) -> Optional[str]:
        """'2025-11 Cumulative Update ... (KB5068861)' in the catalog -> '2025-Nov' (the MSRC document id)."""
        import calendar
        try:
            rows = self.catalog.search(f"KB{kb}", max_pages=1)
        except HttpError:
            return None
        for row in rows:
            m = _LEADING_DATE.match(row.get("title", ""))
            if m and 1 <= int(m.group(2)) <= 12:
                return f"{m.group(1)}-{calendar.month_abbr[int(m.group(2))]}"
        return None

    def _find_vuln(self, cve: str, document: Optional[str]) -> tuple[Vulnerability, str]:
        cve = cve.strip().upper()
        for did in self._documents_for(document, cve=cve):
            v = self.document(did).find_cve(cve)
            if v:
                return v, did
        raise ValueError(f"{cve} not found in {document or 'the documents that list it'}")

    # -- 1. vulnerability -------------------------------------------------------
    def vulnerability(self, cve: str, detail: str = "summary", document: Optional[str] = None) -> dict[str, Any]:
        v, did = self._find_vuln(cve, document)
        doc = v.doc
        groups = v.kb_articles()
        # product lines keyed by the KB set that fixes them
        lines: dict[tuple[str, ...], dict[str, Any]] = {}
        sev = v.severity_by_product
        for pid in v.affected_product_ids:
            kbs = tuple(g["kb"] for g in groups if g.get("kb") and pid in g["product_ids"])
            line = lines.setdefault(kbs, {"product_ids": [], "names": [], "severity": ""})
            line["product_ids"].append(pid)
            line["names"].append(doc.product_name(pid))
            if _severity_rank(sev.get(pid, "")) > _severity_rank(line["severity"]):
                line["severity"] = sev.get(pid, "")
        product_lines = []
        for kbs, line in lines.items():
            kb_info = [g for g in groups if g.get("kb") in kbs]
            product_lines.append(_drop_empty({
                "products": collapse_products(line["names"]), "severity": line["severity"],
                "kbs": [_drop_empty({"kb": g["kb"], "subtype": g["subtype"], "fixed_builds": g["fixed_builds"],
                                     "restart_required": g["restart_required"], "supersedence": g["supersedence"],
                                     "support_url": g["support_url"]}) for g in kb_info],
                "no_kb_remediation": None if kbs else True,
            }))
        best = max(v.cvss(), key=lambda s: s.get("base_score") or 0, default={})
        out = _drop_empty({
            "cve": v.cve, "title": v.title, "document_id": did, "severity": v.max_severity,
            "impact": ", ".join(v.impacts), "cvss_max": v.max_base_score, "cvss_vector": best.get("vector"),
            "exploited": v.exploit_status.get("exploited"), "publicly_disclosed": v.exploit_status.get("publicly_disclosed"),
            "latest_software_release": v.exploit_status.get("latest_software_release"),
            "customer_action_required": v.customer_action_required, "cna": v.cna, "tags": v.tags,
            "cwe": [f"{c['id']} {c['name']}" for c in v.cwe], "description": v.description,
            "affected_product_count": len(v.affected_product_ids), "product_lines": product_lines,
            "update_guide_url": f"https://msrc.microsoft.com/update-guide/vulnerability/{v.cve}",
        })
        if detail == "full":
            out["faq"] = v.faq
            out["affected_products"] = [{"product_id": p, "name": doc.product_name(p)} for p in v.affected_product_ids]
            out["remediations"] = [r.to_dict(doc) for r in v.remediations()]
            out["acknowledgments"] = v.acknowledgments()
            out["revision_history"] = v.revision_history()
        return out

    # -- 2. kb ------------------------------------------------------------------
    def kb(self, kb: str, document: Optional[str] = None, recent: int = 3, cve_limit: int = 10,
           detail: str = "summary") -> dict[str, Any]:
        k = normalize_kb(kb)
        if not k:
            raise ValueError(f"{kb!r} is not a KB number")
        doc_ids = self._documents_for(document, recent=recent)
        found: list[tuple[str, dict[str, Any], list[Vulnerability]]] = []
        for did in doc_ids:
            doc = self.document(did)
            e = doc.kb_index().get(k)
            if e:
                found.append((did, e, doc.find_by_kb(k)))
        resolved_via = None
        if not found and not document:
            # the KB's catalog title starts with yyyy-mm: one cheap request names the right document
            guess = self._document_from_catalog(k)
            if guess and guess not in doc_ids:
                doc = self.document(guess)
                e = doc.kb_index().get(k)
                doc_ids.append(guess)
                if e:
                    found.append((guess, e, doc.find_by_kb(k)))
                    resolved_via = "catalog title date"
        if not found:
            return {"kb": k, "found": False, "searched_documents": doc_ids,
                    "hint": "widen the search with document='<yyyy>' or recent=12; the KB may be older or not security-related"}
        did, e, vulns = found[0]
        vulns = sorted(vulns, key=lambda v: (-_severity_rank(v.max_severity), -(v.max_base_score or 0), v.cve))
        rows, more = _cap([_vuln_row(v, did, kb_limit=3) for v in vulns], cve_limit)
        out = _drop_empty({
            "kb": k, "found": True, "document_ids": [d for d, _, _ in found], "subtype": e["subtype"],
            "max_severity": e["max_severity"], "restart_required": e["restart_required"],
            "supersedence": e["supersedence"], "fixed_builds": e["fixed_builds"],
            "products": collapse_products(e["products"]), "product_count": len(e["product_ids"]),
            "catalog_url": e["catalog_url"], "support_url": e["support_url"],
            "cve_count": len(vulns), "exploited_cves": e["exploited_cves"],
            "cves": rows, "cves_truncated": more or None, "resolved_via": resolved_via,
        })
        if detail == "full":
            out["product_ids"] = e["product_ids"]
            out["cves"] = [_vuln_row(v, did) for v in vulns]
            out.pop("cves_truncated", None)
        return out

    # -- 3. search --------------------------------------------------------------
    def search(self, document: Optional[str] = None, since: Optional[str] = None, severity: Optional[str] = None,
               exploited: bool = False, publicly_disclosed: bool = False, product: Optional[str] = None,
               impact: Optional[str] = None, kb: Optional[str] = None, min_score: Optional[float] = None,
               title: Optional[str] = None, limit: int = 25) -> dict[str, Any]:
        doc_ids = self._documents_for(document, since=since)
        rows: list[dict[str, Any]] = []
        for did in doc_ids:
            doc = self.document(did)
            pids = {p.product_id for p in doc.find_products(product)} if product else None
            for v in doc.vulnerabilities():
                if severity and v.max_severity.lower() != severity.lower():
                    continue
                if exploited and not v.exploited:
                    continue
                if publicly_disclosed and not v.publicly_disclosed:
                    continue
                if pids is not None and not v.affects_product(pids):
                    continue
                if impact and not any(re.search(impact, i, re.I) for i in v.impacts):
                    continue
                if kb and not v.has_kb(kb):
                    continue
                if min_score is not None and (v.max_base_score is None or v.max_base_score < min_score):
                    continue
                if title and not re.search(title, v.title, re.I):
                    continue
                rows.append(_vuln_row(v, did))
        # MSRC sometimes publishes the same month under two IDs (2026-Dec and Dec-2026): keep the newest per CVE
        seen: set[str] = set()
        rows = [r for r in rows if not (r["cve"] in seen or seen.add(r["cve"]))]
        rows.sort(key=lambda r: (-_severity_rank(r.get("severity", "")), -(r.get("score") or 0)))
        kept, more = _cap(rows, max(1, limit))
        return _drop_empty({"documents": doc_ids, "matched": len(rows), "returned": len(kept),
                            "truncated": more or None, "vulnerabilities": kept})

    # -- 4. find_fix ------------------------------------------------------------
    def find_fix(self, cve_or_kb: str, product: Optional[str] = None, arch: Optional[str] = "x64",
                 verify: bool = True, document: Optional[str] = None, max_packages: int = 5,
                 max_kbs: int = 3, include_prefetch: bool = True) -> dict[str, Any]:
        """CVE or KB -> KB(s) -> Update Catalog package(s) with URL, size, hashes, install command."""
        key = cve_or_kb.strip()
        out: dict[str, Any] = {"query": key, "arch": arch, "product_filter": product}
        groups: list[dict[str, Any]] = []
        if classify_key(key) == "cve":
            v, did = self._find_vuln(key, document)
            out.update(_drop_empty({"cve": v.cve, "title": v.title, "document_id": did, "severity": v.max_severity,
                                    "impact": ", ".join(v.impacts), "exploited": v.exploit_status.get("exploited")}))
            groups = [g for g in v.kb_articles() if g.get("kb")]
            if not groups:
                other = [r.to_dict(v.doc) for r in v.remediations() if r.type_code in (2, 0, 1)]
                out["no_kb_remediation"] = True
                out["remediations"] = other[:5]
                out["note"] = "No KB-based Vendor Fix; follow the remediation URL (Click-to-Run, Edge, Mariner, Azure and some others are not serviced through the catalog)."
                return out
        else:
            k = normalize_kb(key)
            if not k:
                raise ValueError("cve_or_kb must be a CVE (CVE-2025-62215) or a KB number (KB5068861)")
            info = self.kb(k, document=document)
            if not info.get("found"):
                return {**out, **info}
            out.update({"kb": k, "severity": info.get("max_severity"), "cve_count": info.get("cve_count"),
                        "document_id": info["document_ids"][0]})
            groups = [{"kb": k, "subtype": info.get("subtype"), "fixed_builds": info.get("fixed_builds", []),
                       "restart_required": info.get("restart_required"), "supersedence": info.get("supersedence"),
                       "support_url": info.get("support_url"), "products": [],
                       "product_ids": []}]
            e = self.document(out["document_id"]).kb_index()[k]
            groups[0]["products"], groups[0]["product_ids"] = e["products"], e["product_ids"]

        if product:
            rx = re.compile(product, re.I)
            filtered = [g for g in groups if any(rx.search(p) for p in g["products"])]
            if filtered:
                groups = filtered
            else:
                out["warning"] = f"no product matched {product!r}; showing all KBs"
        if arch:
            arch_rx = re.compile({"x64": r"x64-based", "arm64": r"ARM64-based", "x86": r"32-bit"}.get(arch.lower(), arch), re.I)
            narrowed = [g for g in groups if any(arch_rx.search(p) for p in g["products"]) or
                        not any(_ARCH_SUFFIX.search(p) for p in g["products"])]
            groups = narrowed or groups

        groups.sort(key=lambda g: (g.get("subtype") != "Security Update", g["kb"]))
        kept, more = _cap(groups, max_kbs)
        out["kbs_truncated"] = more or None
        results = []
        for g in kept:
            prod_names = g["products"]
            if product:
                prod_names = [p for p in prod_names if re.search(product, p, re.I)] or prod_names
            entry = _drop_empty({
                "kb": g["kb"], "subtype": g.get("subtype"), "fixed_builds": g.get("fixed_builds"),
                "restart_required": g.get("restart_required"), "supersedence": g.get("supersedence"),
                "support_url": g.get("support_url"), "products": collapse_products(prod_names),
            })
            entry["packages"] = self._packages_for_kb(g["kb"], product, arch, verify, max_packages, include_prefetch)
            results.append(entry)
        out["kbs"] = results
        return _drop_empty(out)

    def _packages_for_kb(self, kb: str, product: Optional[str], arch: Optional[str], verify: bool,
                         max_packages: int, include_prefetch: bool) -> list[dict[str, Any]]:
        try:
            rows = self.catalog.search(f"KB{kb}")
        except HttpError as exc:
            return [{"error": f"catalog search failed: {exc}"}]
        from .catalog import filter_rows
        candidates = filter_rows(rows, arch=arch, title=product) if product else filter_rows(rows, arch=arch)
        title_filter_applied = bool(product) and bool(candidates)
        if not candidates:
            candidates = filter_rows(rows, arch=arch)
        if not candidates:
            return [{"note": f"no catalog package found for KB{kb}" + (f" ({arch})" if arch else "")}]
        packages = []
        for row in candidates[:max_packages]:
            pkg: dict[str, Any] = _drop_empty({
                "update_id": row["update_id"], "title": row["title"], "products": row["products"],
                "classification": row["classification"], "last_updated": row["last_updated"],
                "architecture": row["architecture"], "total_size_bytes": row["size_bytes"],
                "title_filter_applied": None if title_filter_applied else False,
            })
            try:
                det = self.catalog.details(row["update_id"])
                pkg.update(_drop_empty({
                    "msrc_severity": det.get("msrc_severity"), "restart_behavior": det.get("restart_behavior"),
                    "superseded_by_count": len(det.get("superseded_by") or []),
                    "newest_superseding": _newest_title(det.get("superseded_by") or []),
                }))
            except HttpError as exc:
                pkg["details_error"] = str(exc)
            try:
                files = self.catalog.download_files(row["update_id"])
            except HttpError as exc:
                pkg["files_error"] = str(exc)
                packages.append(pkg)
                continue
            shaped = []
            for f in files:
                if verify:
                    f = verify_file_entry(self.http, f)
                item = _drop_empty({
                    "file_name": f["file_name"], "is_primary": f.get("is_primary"), "url": f["url"],
                    "size": f.get("size"), "sha1": f.get("sha1"), "sha256": f.get("sha256"),
                    "exists": f.get("exists"), "etag_matches_sha1": f.get("etag_matches_sha1"),
                })
                if include_prefetch and f.get("sha1"):
                    item["bigfix_prefetch"] = (f"prefetch {f['file_name']} sha1:{f['sha1']} "
                                               f"size:{f.get('size') if f.get('size') is not None else '<SIZE>'} {f['url']} sha256:{f['sha256']}")
                shaped.append(item)
            pkg["files"] = shaped
            primary = next((f for f in files if f.get("is_primary")), files[0] if files else None)
            if primary:
                ic = install_command(primary["file_name"], row["title"])
                pkg["install"] = _drop_empty({"command": ic["command"], "alternative": (ic["alternatives"] or [None])[0],
                                              "note": (ic["notes"] or [None])[0]})
                if len(files) > 1:
                    pkg["install"]["prerequisites"] = [f["file_name"] for f in files if not f.get("is_primary")]
            packages.append(pkg)
        if len(candidates) > max_packages:
            packages.append({"note": f"{len(candidates) - max_packages} more catalog packages matched; raise max_packages or narrow product/arch"})
        return packages

    # -- 5. verify_url ----------------------------------------------------------
    def verify_url(self, url: str, expect_sha1: Optional[str] = None, expect_sha256: Optional[str] = None,
                   expect_size: Optional[int] = None, compute_hashes: bool = False) -> dict[str, Any]:
        r = head_check(self.http, url)
        out = _drop_empty({"url": url, "exists": r["exists"], "status": r["status"], "size": r["size"],
                           "last_modified": r["last_modified"], "etag_sha1": r.get("etag_sha1"), "error": r.get("error")})
        if expect_size is not None:
            out["size_matches"] = r["size"] == expect_size
        if expect_sha1 and r.get("etag_sha1"):
            out["etag_matches_expected_sha1"] = r["etag_sha1"] == expect_sha1.lower()
        if compute_hashes and r["exists"]:
            h = hash_url(self.http, url)
            out["computed"] = h
            if expect_sha1:
                out["sha1_matches"] = h["sha1"] == expect_sha1.lower()
            if expect_sha256:
                out["sha256_matches"] = h["sha256"] == expect_sha256.lower()
        return out


# -- tool contract -------------------------------------------------------------
@dataclass(frozen=True)
class ToolSpec:
    name: str
    method: str
    description: str
    input_schema: dict[str, Any]


def _s(type_: str, desc: str, **kw: Any) -> dict[str, Any]:
    d = {"type": type_, "description": desc}
    d.update(kw)
    return d


TOOL_SPECS: list[ToolSpec] = [
    ToolSpec(
        "msrc_find_fix", "find_fix",
        "One call from a Microsoft CVE or KB number to the deployable fix: the KB(s), fixed build numbers, restart "
        "requirement, supersedence, and the Microsoft Update Catalog package(s) with direct download URL, size in bytes, "
        "SHA1, SHA256, existence check, newest superseding update, a silent install command and a BigFix prefetch line. "
        "Use this instead of chaining msrc_vulnerability + catalog lookups. Narrow with product (regex on the MSRC product "
        "name, e.g. 'Windows 11 Version 24H2' or 'Windows Server 2022') and arch. Install command conventions: .msu -> "
        "wusa /quiet /norestart (alt. DISM /Add-Package); .cab -> DISM; .msp -> msiexec /p /qn; .exe -> product-specific "
        "switch. Exit code 3010 = success, restart required; 0x80240017 = not applicable; 0x240006 = already installed.",
        {"type": "object", "properties": {
            "cve_or_kb": _s("string", "CVE id (CVE-2025-62215) or KB number (KB5068861 / 5068861)"),
            "product": _s("string", "regex on the MSRC product name to pick the product line, e.g. 'Windows 11 Version 24H2'"),
            "arch": _s("string", "x64 (default), arm64, x86, or '' for all", enum=["x64", "arm64", "x86", ""]),
            "verify": _s("boolean", "HEAD each file for existence, size and ETag/SHA1 agreement (default true)"),
            "document": _s("string", "MSRC document id (2025-Nov) or year to search instead of auto-resolving"),
            "max_packages": _s("integer", "catalog packages per KB (default 5)"),
            "max_kbs": _s("integer", "KBs to resolve when a CVE spans many product lines (default 3)"),
            "include_prefetch": _s("boolean", "emit a BigFix ActionScript prefetch line per file (default true)"),
        }, "required": ["cve_or_kb"], "additionalProperties": False},
    ),
    ToolSpec(
        "msrc_vulnerability", "vulnerability",
        "Everything MSRC publishes about one CVE, compacted: title, severity, impact, CVSS, exploit status, CWE, "
        "description, and product lines grouped by the KB that fixes them (with fixed builds, restart, supersedence). "
        "detail='full' adds FAQ, raw remediations, every affected product id, acknowledgments and revision history.",
        {"type": "object", "properties": {
            "cve": _s("string", "CVE id, e.g. CVE-2025-62215"),
            "detail": _s("string", "summary (default) or full", enum=["summary", "full"]),
            "document": _s("string", "MSRC document id to read instead of auto-resolving via /updates('CVE')"),
        }, "required": ["cve"], "additionalProperties": False},
    ),
    ToolSpec(
        "msrc_kb", "kb",
        "What a Microsoft KB fixes: the CVEs (sorted by severity), products, update type (Security Update / Hotpatch / "
        "Monthly Rollup), fixed builds, restart requirement, the KB it supersedes, catalog and support URLs. Searches the "
        "3 most recent MSRC documents, then the month named by the KB's Update Catalog title, unless document is given.",
        {"type": "object", "properties": {
            "kb": _s("string", "KB number, KB5068861 or 5068861"),
            "document": _s("string", "MSRC document id (2025-Nov) or year (2025) to search"),
            "recent": _s("integer", "how many recent monthly documents to scan when document is not given (default 3)"),
            "cve_limit": _s("integer", "CVE rows to return (default 10)"),
            "detail": _s("string", "summary (default) or full", enum=["summary", "full"]),
        }, "required": ["kb"], "additionalProperties": False},
    ),
    ToolSpec(
        "msrc_search", "search",
        "List and filter Microsoft security vulnerabilities: by document (2026-Dec), CVE-containing document, year, or "
        "since a date (90d, 2026-11-01); by severity, exploited-in-the-wild, publicly disclosed, product (regex), impact "
        "(regex, e.g. 'Remote Code'), KB, minimum CVSS, title. One compact row per CVE, sorted by severity then score, "
        "capped by limit. Use it for 'what was released', 'what is exploited this month', 'which CVEs affect X'.",
        {"type": "object", "properties": {
            "document": _s("string", "MSRC document id, CVE, or year; default: the newest document"),
            "since": _s("string", "YYYY-MM-DD or relative (30d, 6m): all documents released since then"),
            "severity": _s("string", "Critical, Important, Moderate or Low", enum=["Critical", "Important", "Moderate", "Low"]),
            "exploited": _s("boolean", "only CVEs with Exploited:Yes"),
            "publicly_disclosed": _s("boolean", "only CVEs with Publicly Disclosed:Yes"),
            "product": _s("string", "regex on product name or family, e.g. 'Windows Server 2025', 'SQL Server'"),
            "impact": _s("string", "regex on impact, e.g. 'Remote Code Execution'"),
            "kb": _s("string", "only CVEs fixed by this KB"),
            "min_score": _s("number", "minimum CVSS base score"),
            "title": _s("string", "regex on the CVE title"),
            "limit": _s("integer", "max rows (default 25)"),
        }, "required": [], "additionalProperties": False},
    ),
    ToolSpec(
        "msrc_verify_url", "verify_url",
        "Check that a download URL exists (HTTP HEAD): status, size, last-modified and, on Microsoft download hosts, the "
        "ETag decoded as SHA1 so it can be compared with an expected hash without downloading. compute_hashes=true "
        "streams the file and computes SHA1/SHA256 (slow for multi-GB packages).",
        {"type": "object", "properties": {
            "url": _s("string", "the download URL"),
            "expect_sha1": _s("string", "expected SHA1 hex"),
            "expect_sha256": _s("string", "expected SHA256 hex"),
            "expect_size": _s("integer", "expected size in bytes"),
            "compute_hashes": _s("boolean", "download and hash the content (default false)"),
        }, "required": ["url"], "additionalProperties": False},
    ),
]

TOOLS_BY_NAME = {t.name: t for t in TOOL_SPECS}


def call_tool(tools: MsrcTools, name: str, arguments: Optional[dict[str, Any]] = None) -> dict[str, Any]:
    """Dispatch by tool name with light argument validation (unknown keys rejected, blanks dropped)."""
    spec = TOOLS_BY_NAME.get(name)
    if spec is None:
        raise ValueError(f"unknown tool {name!r}; known: {', '.join(TOOLS_BY_NAME)}")
    args = dict(arguments or {})
    allowed = set(spec.input_schema["properties"])
    unknown = set(args) - allowed
    if unknown:
        raise ValueError(f"{name}: unknown argument(s) {sorted(unknown)}; allowed: {sorted(allowed)}")
    for req in spec.input_schema.get("required", []):
        if args.get(req) in (None, ""):
            raise ValueError(f"{name}: '{req}' is required")
    args = {k: v for k, v in args.items() if v is not None}
    if "arch" in args and args["arch"] == "":
        args["arch"] = None
    fn: Callable[..., dict[str, Any]] = getattr(tools, spec.method)
    return fn(**args)


def tool_definitions(*, strict: bool = False) -> list[dict[str, Any]]:
    """Tool definitions in the Claude Messages API shape (name, description, input_schema)."""
    out = []
    for t in TOOL_SPECS:
        d = {"name": t.name, "description": t.description, "input_schema": t.input_schema}
        if strict:
            d["strict"] = True
        out.append(d)
    return out


def mcp_tool_definitions() -> list[dict[str, Any]]:
    """Tool definitions in the MCP shape (name, description, inputSchema)."""
    return [{"name": t.name, "description": t.description, "inputSchema": t.input_schema} for t in TOOL_SPECS]


def to_text(result: Any) -> str:
    return json.dumps(result, ensure_ascii=False, separators=(",", ":"), default=str)
