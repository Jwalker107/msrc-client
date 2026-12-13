"""Command-line interface: ``msrc <command> [options]``.

Every MSRC CVRF v3.0 endpoint is reachable (``updates``, ``cvrf``, ``csaf``,
``metadata``, ``service``, plus ``api`` for raw paths), and higher-level
commands answer the questions an operator usually has: what was released
recently, what is known about a CVE / KB / product, which package fixes it,
where to download it, what its hashes are, and how to install it silently.
"""
from __future__ import annotations

import argparse
import logging
import os
import sys
from datetime import timezone
from pathlib import Path
from typing import Any, Optional, Sequence

from . import __version__
from .api import (CSAF_KINDS, DEFAULT_BASE_URL, CSAF_BASE_URL, SWAGGER_UI_URL, SWAGGER_URL, MsrcApi, classify_key,
                  parse_user_date, sort_document_ids)
from .catalog import CATALOG_BASE_URL, UpdateCatalog
from .cvrf import CvrfDocument, Vulnerability, normalize_kb
from .http import DiskCache, HttpClient, HttpError, default_cache_dir
from .install import install_command
from .output import FORMATS, render, write_output
from .tools import TOOL_SPECS, MsrcTools, call_tool
from .verify import hash_url, head_check, verify_file_entry

log = logging.getLogger("msrc_client.cli")

VULN_COLUMNS = ["cve", "severity", "impact", "base_score", "exploited", "publicly_disclosed", "kbs", "title"]
UPDATE_COLUMNS = ["ID", "DocumentTitle", "InitialReleaseDate", "CurrentReleaseDate", "CvrfUrl"]
CATALOG_COLUMNS = ["update_id", "kb", "architecture", "title", "products", "classification", "last_updated", "size"]


class Context:
    def __init__(self, args: argparse.Namespace):
        self.args = args
        cache = None
        if not args.no_cache:
            cache = DiskCache(Path(args.cache_dir) if args.cache_dir else default_cache_dir(), ttl=args.cache_ttl)
            if args.refresh:
                cache.ttl = 0  # never read, still write
        self.http = HttpClient(timeout=args.timeout, retries=args.retries, cache=cache)
        self.api = MsrcApi(self.http, base_url=args.base_url, csaf_base_url=args.csaf_base_url,
                           api_key=args.api_key or os.environ.get("MSRC_API_KEY"))
        self.catalog = UpdateCatalog(self.http, base_url=args.catalog_base_url)
        self._docs: dict[str, CvrfDocument] = {}

    def tools(self) -> MsrcTools:
        """The shaped tool layer (same code the MCP server and Claude adapter use)."""
        t = MsrcTools(self.api, self.catalog, self.http)
        t._docs = self._docs
        return t

    def document(self, doc_id: str) -> CvrfDocument:
        if doc_id not in self._docs:
            log.info("loading CVRF document %s", doc_id)
            self._docs[doc_id] = CvrfDocument(self.api.cvrf(doc_id, "json"))
        return self._docs[doc_id]

    def select_documents(self, *, ids: Sequence[str] = (), recent: Optional[int] = None, year: Optional[str] = None,
                         cve: Optional[str] = None, default_recent: int = 1) -> list[str]:
        """Resolve --id / --recent / --year / a CVE into a newest-first list of document IDs."""
        out: list[str] = []
        for key in ids:
            kind = classify_key(key)
            if kind == "document":
                out.append(key)
            elif kind in ("cve", "year"):
                out.extend(self.api.resolve_document_ids(key))
            else:
                raise SystemExit(f"--id {key!r} is not a document ID (yyyy-mmm), CVE or year")
        if year:
            out.extend(self.api.resolve_document_ids(str(year)))
        if cve and not out:
            out.extend(self.api.resolve_document_ids(cve))
        if recent:
            out.extend(self.api.recent_document_ids(recent))
        if not out and not ids and not year and not cve:
            out.extend(self.api.recent_document_ids(default_recent))
        seen: list[str] = []
        for d in out:
            if d not in seen:
                seen.append(d)
        return sort_document_ids(seen)

    def emit(self, obj: Any, *, root: str = "result", columns: Optional[Sequence[str]] = None,
             raw_text: Optional[str] = None) -> None:
        write_output(render(obj, self.args.format, root=root, columns=columns, raw_text=raw_text), self.args.out)


# -- command implementations ---------------------------------------------------
def cmd_updates(ctx: Context, a: argparse.Namespace) -> None:
    since = parse_user_date(a.since) if a.since else None
    until = parse_user_date(a.until) if a.until else None
    if a.format == "xml" and not (a.key or since or until or a.year or a.limit):
        ctx.emit(None, raw_text=ctx.api.updates(odata_filter=a.filter, orderby=a.orderby, skip=a.skip, fmt="xml"))
        return
    if a.key:
        rows = ctx.api.update_summaries(a.key)
        rows = sorted(rows, key=lambda r: r.get("InitialReleaseDate", ""), reverse=True)
    else:
        rows = ctx.api.list_updates(year=a.year, since=since, until=until, date_field=a.date_field,
                                    odata_filter=a.filter, orderby=a.orderby, skip=a.skip)
    if a.limit:
        rows = rows[: a.limit]
    if a.ids_only:
        ctx.emit([r.get("ID") for r in rows], root="updates")
    else:
        ctx.emit(rows, root="updates", columns=UPDATE_COLUMNS)


def cmd_cvrf(ctx: Context, a: argparse.Namespace) -> None:
    if a.summary:
        doc = ctx.document(a.id)
        s = doc.summary()
        if a.notes:
            s["document_notes"] = doc.document_notes()
        ctx.emit(s, root="document")
        return
    if a.format == "xml":
        ctx.emit(None, raw_text=ctx.api.cvrf(a.id, "xml"))
    elif a.format == "json":
        ctx.emit(ctx.api.cvrf(a.id, "json"), root="cvrfdoc")
    else:
        ctx.emit(ctx.document(a.id).summary(), root="document")


def _vuln_filter(v: Vulnerability, a: argparse.Namespace) -> bool:
    import re
    if a.cve and v.cve.upper() not in {c.upper() for c in a.cve}:
        return False
    if a.kb and not any(v.has_kb(k) for k in a.kb):
        return False
    if a.product_id and not v.affects_product(a.product_id):
        return False
    if a.product:
        ids = {p.product_id for p in v.doc.find_products(a.product)}
        if not v.affects_product(ids):
            return False
    if a.severity and v.max_severity.lower() != a.severity.lower():
        return False
    if a.impact and not any(re.search(a.impact, i, re.I) for i in v.impacts):
        return False
    if a.exploited and not v.exploited:
        return False
    if a.disclosed and not v.publicly_disclosed:
        return False
    if a.min_score is not None and (v.max_base_score is None or v.max_base_score < a.min_score):
        return False
    if a.tag and not any(re.search(a.tag, t, re.I) for t in v.tags):
        return False
    if a.cna and not re.search(a.cna, v.cna, re.I):
        return False
    if a.title and not re.search(a.title, v.title, re.I):
        return False
    return True


def cmd_vulns(ctx: Context, a: argparse.Namespace) -> None:
    doc_ids = ctx.select_documents(ids=a.id, recent=a.recent, year=a.year, cve=(a.cve[0] if a.cve and not a.id else None))
    rows: list[dict[str, Any]] = []
    for did in doc_ids:
        doc = ctx.document(did)
        for v in doc.vulnerabilities():
            if _vuln_filter(v, a):
                if a.full:
                    rows.append(v.to_dict(include_products=not a.no_products, include_faq=not a.no_faq))
                else:
                    r = v.summary()
                    r["document_id"] = did
                    rows.append(r)
    if a.limit:
        rows = rows[: a.limit]
    ctx.emit(rows, root="vulnerabilities", columns=None if a.full else ["document_id"] + VULN_COLUMNS)


def cmd_vuln(ctx: Context, a: argparse.Namespace) -> None:
    cve = a.cve.upper()
    doc_ids = ctx.select_documents(ids=a.id, cve=cve)
    if not doc_ids:
        raise SystemExit(f"{cve}: no MSRC document references this CVE")
    found = None
    for did in doc_ids:
        found = ctx.document(did).find_cve(cve)
        if found:
            break
    if not found:
        raise SystemExit(f"{cve}: listed by /updates but not found in {', '.join(doc_ids)}")
    d = found.to_dict(include_products=not a.no_products, include_faq=not a.no_faq, include_history=a.history)
    d["update_summaries"] = ctx.api.update_summaries(cve)
    if a.csaf:
        try:
            d["csaf"] = ctx.api.csaf_document(cve)
        except HttpError as exc:
            d["csaf_error"] = str(exc)
    ctx.emit(d, root="vulnerability")


def cmd_kb(ctx: Context, a: argparse.Namespace) -> None:
    kb = normalize_kb(a.kb)
    if not kb:
        raise SystemExit(f"{a.kb!r} is not a KB number")
    doc_ids = ctx.select_documents(ids=a.id, recent=a.recent, year=a.year, default_recent=3)
    result: dict[str, Any] = {"kb": kb, "searched_documents": doc_ids, "found_in": [], "cves": [], "documents": {}}
    for did in doc_ids:
        doc = ctx.document(did)
        entry = doc.kb_index().get(kb)
        if not entry:
            continue
        result["found_in"].append(did)
        result["documents"][did] = entry
        for v in doc.find_by_kb(kb):
            s = v.summary()
            s["document_id"] = did
            result["cves"].append(s)
    first = next(iter(result["documents"].values()), None)
    if first:
        for k in ("subtype", "catalog_url", "support_url", "supersedence", "restart_required", "fixed_builds", "products", "product_ids"):
            result[k] = first.get(k)
        result["max_severity"] = max((d["max_severity"] for d in result["documents"].values()), default="",
                                     key=lambda s: {"critical": 4, "important": 3, "moderate": 2, "low": 1}.get(s.lower(), 0))
    if a.downloads:
        result["downloads"] = _resolve_downloads(ctx, f"KB{kb}", a)
    ctx.emit(result, root="kb")


def cmd_kbs(ctx: Context, a: argparse.Namespace) -> None:
    doc_ids = ctx.select_documents(ids=a.id, recent=a.recent, year=a.year)
    rows = []
    for did in doc_ids:
        for e in ctx.document(did).kb_index().values():
            e["cve_count"] = len(e["cves"])
            if a.product and not any(__import__("re").search(a.product, p, __import__("re").I) for p in e["products"]):
                continue
            rows.append(e)
    rows.sort(key=lambda e: (e["document_id"], e["kb"]))
    ctx.emit(rows, root="kbs", columns=["document_id", "kb", "subtype", "max_severity", "cve_count", "restart_required",
                                        "supersedence", "fixed_builds", "catalog_url"])


def cmd_products(ctx: Context, a: argparse.Namespace) -> None:
    doc_ids = ctx.select_documents(ids=a.id, recent=a.recent, year=a.year)
    rows = []
    for did in doc_ids:
        doc = ctx.document(did)
        prods = doc.find_products(a.pattern) if a.pattern else list(doc.products.values())
        for p in prods:
            if a.family and (p.family or "").lower() != a.family.lower():
                continue
            d = p.to_dict()
            d["document_id"] = did
            rows.append(d)
    ctx.emit(rows, root="products", columns=["document_id", "product_id", "family", "name", "cpe"])


def cmd_product(ctx: Context, a: argparse.Namespace) -> None:
    doc_ids = ctx.select_documents(ids=a.id, recent=a.recent, year=a.year)
    out: dict[str, Any] = {"pattern": a.pattern, "searched_documents": doc_ids, "products": [], "vulnerabilities": [], "kbs": []}
    seen_kbs: dict[str, dict[str, Any]] = {}
    for did in doc_ids:
        doc = ctx.document(did)
        prods, vulns = doc.find_by_product(a.pattern)
        ids = {p.product_id for p in prods}
        for p in prods:
            d = p.to_dict()
            d["document_id"] = did
            out["products"].append(d)
        for v in vulns:
            s = v.summary()
            s["document_id"] = did
            s["kbs"] = [g["kb"] for g in v.kb_articles() if g.get("kb") and ids & set(g["product_ids"])]
            if a.exploited and not v.exploited:
                continue
            if a.severity and v.max_severity.lower() != a.severity.lower():
                continue
            out["vulnerabilities"].append(s)
        for kb, e in doc.kb_index().items():
            if ids & set(e["product_ids"]):
                e2 = dict(e)
                e2["products"] = [n for pid, n in zip(e["product_ids"], e["products"]) if pid in ids]
                e2["product_ids"] = [pid for pid in e["product_ids"] if pid in ids]
                seen_kbs.setdefault(f"{did}:{kb}", e2)
    out["kbs"] = list(seen_kbs.values())
    if not out["products"]:
        out["hint"] = "no product matched; try `msrc products <pattern>` to see names, or a family such as 'Windows'"
    ctx.emit(out, root="product")


def cmd_csaf(ctx: Context, a: argparse.Namespace) -> None:
    kind = "vex" if a.vex else "advisories"
    if a.path:
        txt = ctx.api.csaf(a.path, fmt="json" if a.path.endswith(".json") else "text")
        if isinstance(txt, str):
            ctx.emit(None, raw_text=txt)
        else:
            ctx.emit(txt, root="csaf")
        return
    ctx.emit(ctx.api.csaf_document(a.cve, kind, a.year), root="csaf")


def cmd_csaf_index(ctx: Context, a: argparse.Namespace) -> None:
    kind = "vex" if a.vex else "advisories"
    if a.changes:
        rows = ctx.api.csaf_changes(kind)
        if a.since:
            s = parse_user_date(a.since).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            rows = [r for r in rows if r["changed"] >= s]
        if a.limit:
            rows = rows[: a.limit]
        ctx.emit(rows, root="changes", columns=["path", "changed"])
    else:
        paths = ctx.api.csaf_index(kind)
        if a.year:
            paths = [p for p in paths if p.startswith(f"{a.year}/")]
        if a.limit:
            paths = paths[-a.limit:]
        ctx.emit(paths, root="index")


def cmd_csaf_provider(ctx: Context, a: argparse.Namespace) -> None:
    ctx.emit(ctx.api.csaf_provider_metadata(), root="provider_metadata")


def _resolve_downloads(ctx: Context, query: str, a: argparse.Namespace) -> list[dict[str, Any]]:
    entries = ctx.catalog.resolve(query, arch=a.arch, product=a.product_filter, classification=a.classification,
                                  title=a.title_filter, max_results=a.max, max_pages=a.max_pages,
                                  include_details=not a.no_details)
    save_dir = Path(a.save_dir) if getattr(a, "save_dir", None) else None
    if save_dir:
        save_dir.mkdir(parents=True, exist_ok=True)
    for e in entries:
        files = []
        for f in e.get("files", []):
            if a.verify or a.hash:
                f = verify_file_entry(ctx.http, f, compute_hashes=a.hash, save_dir=save_dir)
            f["install"] = install_command(f["file_name"], e.get("title", ""), allow_restart=a.allow_restart)
            if a.prefetch:
                size = f.get("size")
                f["bigfix_prefetch"] = (f"prefetch {f['file_name']} sha1:{f['sha1']} size:{size if size is not None else '<SIZE>'} "
                                        f"{f['url']} sha256:{f['sha256']}")
            files.append(f)
        e["files"] = files
    return entries


def cmd_downloads(ctx: Context, a: argparse.Namespace) -> None:
    query = a.query
    kb = normalize_kb(query)
    if kb:
        query = f"KB{kb}"
    entries = _resolve_downloads(ctx, query, a)
    if a.format == "table":
        rows = []
        for e in entries:
            for f in e["files"]:
                rows.append({"update_id": e["update_id"], "title": e["title"], "file_name": f["file_name"],
                             "size": f.get("size", e.get("size_bytes")), "sha1": f.get("sha1"), "sha256": f.get("sha256"),
                             "exists": f.get("exists"), "url": f["url"], "install": f["install"]["command"]})
        ctx.emit(rows, root="downloads", columns=["update_id", "title", "file_name", "size", "sha1", "sha256", "exists", "install", "url"])
    else:
        ctx.emit({"query": query, "results": len(entries), "updates": entries}, root="downloads")


def cmd_find_fix(ctx: Context, a: argparse.Namespace) -> None:
    """CVE/KB -> KB -> catalog package with URL, hashes, install command (the msrc_find_fix tool)."""
    result = ctx.tools().find_fix(a.query, product=a.product, arch=(a.arch or None), verify=not a.no_verify,
                                  document=a.id, max_packages=a.max_packages, max_kbs=a.max_kbs,
                                  include_prefetch=not a.no_prefetch)
    if a.format == "table":
        rows = []
        for kb in result.get("kbs", []):
            for pkg in kb.get("packages", []):
                for f in pkg.get("files", []):
                    rows.append({"kb": kb["kb"], "file_name": f["file_name"], "size": f.get("size"), "sha1": f.get("sha1"),
                                 "exists": f.get("exists"), "install": (pkg.get("install") or {}).get("command"), "url": f["url"]})
        ctx.emit(rows, root="find_fix", columns=["kb", "file_name", "size", "sha1", "exists", "install", "url"])
    else:
        ctx.emit(result, root="find_fix")


def cmd_tool(ctx: Context, a: argparse.Namespace) -> None:
    """Invoke one of the msrc_* tools by name with JSON arguments; prints the tool's compact result."""
    import json as _json
    if a.list:
        ctx.emit([{"name": t.name, "description": t.description, "input_schema": t.input_schema} for t in TOOL_SPECS], root="tools",
                 columns=["name", "description"])
        return
    if not a.name:
        raise SystemExit("tool name required (or --list)")
    args: dict[str, Any] = {}
    if a.json:
        args.update(_json.loads(a.json))
    for kv in a.arg or []:
        if "=" not in kv:
            raise SystemExit(f"--arg expects key=value, got {kv!r}")
        k, v = kv.split("=", 1)
        try:
            args[k] = _json.loads(v)
        except ValueError:
            args[k] = v
    ctx.emit(call_tool(ctx.tools(), a.name, args), root=a.name)


def cmd_catalog(ctx: Context, a: argparse.Namespace) -> None:
    if a.catalog_cmd == "search":
        if a.all:
            rows = ctx.catalog.search(a.query, max_pages=a.max_pages)
            ctx.emit(rows, root="catalog", columns=CATALOG_COLUMNS)
        else:
            page = ctx.catalog.search_page(a.query, a.page)
            ctx.emit(page if a.format != "table" else page["results"], root="catalog", columns=CATALOG_COLUMNS)
    elif a.catalog_cmd == "details":
        ctx.emit(ctx.catalog.details(a.update_id), root="update")
    elif a.catalog_cmd == "files":
        files = ctx.catalog.download_files(a.update_id)
        if a.verify:
            files = [verify_file_entry(ctx.http, f) for f in files]
        ctx.emit(files, root="files", columns=["file_name", "size", "sha1", "sha256", "exists", "url"])


def cmd_verify(ctx: Context, a: argparse.Namespace) -> None:
    rows = []
    save_dir = Path(a.save_dir) if a.save_dir else None
    if save_dir:
        save_dir.mkdir(parents=True, exist_ok=True)
    for url in a.url:
        r = head_check(ctx.http, url)
        if a.expect_size is not None:
            r["size_matches"] = (r["size"] == a.expect_size)
        if a.expect_sha1 and r.get("etag_sha1"):
            r["etag_matches_expected_sha1"] = r["etag_sha1"] == a.expect_sha1.lower()
        if a.hash and r["exists"]:
            h = hash_url(ctx.http, url, save_to=(save_dir / url.rsplit("/", 1)[-1]) if save_dir else None)
            r["computed"] = h
            if a.expect_sha1:
                r["sha1_matches"] = h["sha1"] == a.expect_sha1.lower()
            if a.expect_sha256:
                r["sha256_matches"] = h["sha256"] == a.expect_sha256.lower()
        rows.append(r)
    ctx.emit(rows if len(rows) > 1 else rows[0], root="verify", columns=["url", "exists", "status", "size", "last_modified", "etag_sha1"])
    if any(not r["exists"] for r in rows):
        raise SystemExit(2)


def cmd_install_command(ctx: Context, a: argparse.Namespace) -> None:
    ctx.emit(install_command(a.file, a.title or "", allow_restart=a.allow_restart, log_path=a.log_path), root="install")


def cmd_metadata(ctx: Context, a: argparse.Namespace) -> None:
    ctx.emit(None, raw_text=ctx.api.metadata())


def cmd_service(ctx: Context, a: argparse.Namespace) -> None:
    # The service root ignores Accept: application/xml and answers JSON; convert locally for -f xml.
    ctx.emit(ctx.api.service_document("json"), root="service")


def cmd_swagger(ctx: Context, a: argparse.Namespace) -> None:
    if a.summary:
        spec = ctx.api.swagger()
        rows = []
        for path, ops in spec.get("paths", {}).items():
            for method, op in ops.items():
                rows.append({"method": method.upper(), "path": path, "summary": op.get("summary") or "",
                             "parameters": [p.get("name") for p in op.get("parameters", [])]})
        ctx.emit({"swagger_json": SWAGGER_URL, "swagger_ui": SWAGGER_UI_URL, "title": spec.get("info", {}).get("title"),
                  "version": spec.get("info", {}).get("version"), "operations": rows}, root="swagger")
    else:
        ctx.emit(ctx.api.swagger(), root="swagger")


def cmd_api(ctx: Context, a: argparse.Namespace) -> None:
    params = {}
    for p in a.param or []:
        if "=" not in p:
            raise SystemExit(f"--param expects key=value, got {p!r}")
        k, v = p.split("=", 1)
        params[k] = v
    fmt = "xml" if a.format == "xml" else "json"
    resp = ctx.api.raw(a.path, params=params or None, fmt=fmt, use_cache=not a.no_cache)
    if resp.content_type in ("application/json", "text/json"):
        ctx.emit(resp.json(), root="response")  # rendered as json/xml/table as requested
    else:
        ctx.emit(None, raw_text=resp.text())


def cmd_cache(ctx: Context, a: argparse.Namespace) -> None:
    cache = ctx.http.cache or DiskCache(Path(a.cache_dir) if a.cache_dir else default_cache_dir(), ttl=a.cache_ttl)
    if a.cache_cmd == "clear":
        ctx.emit({"cleared_files": cache.clear(), "directory": str(cache.directory)}, root="cache")
    else:
        ctx.emit(cache.stats(), root="cache")


# -- parser -------------------------------------------------------------------
def _add_doc_selection(p: argparse.ArgumentParser, *, recent_help: str = "search the N most recent documents") -> None:
    g = p.add_argument_group("document selection")
    g.add_argument("--id", action="append", default=[], metavar="DOC",
                   help="CVRF document ID (e.g. 2025-Nov); repeatable. A CVE or year is resolved via /updates('key')")
    g.add_argument("--recent", type=int, metavar="N", help=recent_help)
    g.add_argument("--year", metavar="YYYY", help="all documents of a year")


def _add_catalog_filters(p: argparse.ArgumentParser) -> None:
    g = p.add_argument_group("catalog filters")
    g.add_argument("--arch", choices=["x64", "x86", "arm64"], help="keep only packages for this architecture")
    g.add_argument("--product-filter", metavar="REGEX", help="regex on the catalog 'Products' column (e.g. 'Windows 11')")
    g.add_argument("--classification", metavar="REGEX", help="regex on classification (e.g. 'Security Updates')")
    g.add_argument("--title-filter", metavar="REGEX", help="regex on the update title (e.g. '24H2')")
    g.add_argument("--max", type=int, default=25, help="maximum updates to resolve (default 25)")
    g.add_argument("--max-pages", type=int, default=10, help="maximum catalog result pages to read (25 per page)")
    g.add_argument("--no-details", action="store_true", help="skip the ScopedViewInline details request per update")
    g.add_argument("--verify", action="store_true", help="HEAD each file URL: existence, size, last-modified")
    g.add_argument("--hash", action="store_true", help="download each file and compute SHA1/SHA256 (slow, large files)")
    g.add_argument("--save-dir", metavar="DIR", help="with --hash, keep the downloaded files here")
    g.add_argument("--prefetch", action="store_true", help="emit a BigFix ActionScript prefetch line per file")
    g.add_argument("--allow-restart", action="store_true", help="install commands without /norestart")


def _global_options(p: argparse.ArgumentParser, *, suppress: bool = False) -> None:
    """Options accepted both before and after the sub-command name.

    On sub-parsers the defaults are suppressed so a value given before the
    command is not overwritten by the sub-parser's default.
    """
    def d(value: Any) -> Any:
        return argparse.SUPPRESS if suppress else value

    g = p.add_argument_group("output and connection options")
    if not suppress:
        g.add_argument("--version", action="version", version=f"msrc-client {__version__}")
    g.add_argument("-f", "--format", choices=FORMATS, default=d("json"), help="output format (default json)")
    g.add_argument("-o", "--out", metavar="FILE", default=d(None), help="write output to FILE instead of stdout")
    g.add_argument("--base-url", default=d(DEFAULT_BASE_URL), help=f"CVRF API base (default {DEFAULT_BASE_URL})")
    g.add_argument("--csaf-base-url", default=d(CSAF_BASE_URL), help=f"CSAF distribution base (default {CSAF_BASE_URL})")
    g.add_argument("--catalog-base-url", default=d(CATALOG_BASE_URL), help=argparse.SUPPRESS)
    g.add_argument("--api-key", default=d(None), help="optional legacy 'api-key' header (env MSRC_API_KEY); not required by v3.0")
    g.add_argument("--timeout", type=float, default=d(60.0), help="HTTP timeout in seconds (default 60)")
    g.add_argument("--retries", type=int, default=d(4), help="retries on 429/5xx/network errors (default 4)")
    g.add_argument("--cache-dir", default=d(None), help="on-disk cache directory (env MSRC_CACHE_DIR)")
    g.add_argument("--cache-ttl", type=float, default=d(6 * 3600), help="default cache TTL in seconds (default 21600)")
    g.add_argument("--no-cache", action="store_true", default=d(False), help="disable the on-disk cache")
    g.add_argument("--refresh", action="store_true", default=d(False), help="ignore cached copies but refresh them")
    g.add_argument("-v", "--verbose", action="count", default=d(0), help="-v info, -vv debug (to stderr)")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="msrc", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    _global_options(p)
    sub = p.add_subparsers(dest="command", metavar="COMMAND")
    sub.required = True

    s = sub.add_parser("updates", help="security update summaries (GET /updates, /updates('key'))")
    _global_options(s, suppress=True)
    s.add_argument("key", nargs="?", help="document ID (2025-Nov), CVE (CVE-2025-62215) or year (2025)")
    s.add_argument("--year", help="client-side: only this year's documents")
    s.add_argument("--since", metavar="DATE", help="YYYY-MM-DD or relative (90d, 6m, 1y); server-side $filter")
    s.add_argument("--until", metavar="DATE")
    s.add_argument("--date-field", choices=["InitialReleaseDate", "CurrentReleaseDate"], default="InitialReleaseDate")
    s.add_argument("--filter", metavar="ODATA", help="raw $filter expression (date comparisons only are supported server-side)")
    s.add_argument("--orderby", metavar="ODATA", help="raw $orderby, e.g. 'CurrentReleaseDate desc'")
    s.add_argument("--skip", type=int, metavar="N", help="raw $skip")
    s.add_argument("--limit", type=int, metavar="N", help="client-side: first N rows (newest first)")
    s.add_argument("--ids-only", action="store_true")
    s.set_defaults(func=cmd_updates)

    s = sub.add_parser("cvrf", help="one CVRF document (GET /cvrf/{id}); --summary for a digest")
    _global_options(s, suppress=True)
    s.add_argument("id", help="document ID, e.g. 2025-Nov")
    s.add_argument("--summary", action="store_true", help="counts, severities, KBs, families instead of the raw document")
    s.add_argument("--notes", action="store_true", help="with --summary, include the release notes text")
    s.set_defaults(func=cmd_cvrf)

    s = sub.add_parser("vulns", help="list/filter vulnerabilities in one or more documents")
    _global_options(s, suppress=True)
    _add_doc_selection(s)
    f = s.add_argument_group("filters")
    f.add_argument("--cve", action="append", metavar="CVE")
    f.add_argument("--kb", action="append", metavar="KB")
    f.add_argument("--product", metavar="REGEX", help="product name or family regex (e.g. 'Windows Server 2022')")
    f.add_argument("--product-id", action="append", metavar="ID")
    f.add_argument("--severity", choices=["Critical", "Important", "Moderate", "Low"])
    f.add_argument("--impact", metavar="REGEX", help="e.g. 'Remote Code Execution'")
    f.add_argument("--exploited", action="store_true", help="Exploited:Yes only")
    f.add_argument("--disclosed", action="store_true", help="Publicly Disclosed:Yes only")
    f.add_argument("--min-score", type=float, metavar="CVSS")
    f.add_argument("--tag", metavar="REGEX", help="component tag, e.g. 'Windows Kernel'")
    f.add_argument("--cna", metavar="REGEX")
    f.add_argument("--title", metavar="REGEX")
    s.add_argument("--full", action="store_true", help="full per-CVE detail instead of one-line summaries")
    s.add_argument("--no-products", action="store_true")
    s.add_argument("--no-faq", action="store_true")
    s.add_argument("--limit", type=int)
    s.set_defaults(func=cmd_vulns)

    s = sub.add_parser("vuln", help="everything about one CVE: products, severity, KBs, remediations")
    _global_options(s, suppress=True)
    s.add_argument("cve")
    s.add_argument("--id", action="append", default=[], metavar="DOC", help="document to read (default: resolved via /updates('CVE'))")
    s.add_argument("--no-products", action="store_true")
    s.add_argument("--no-faq", action="store_true")
    s.add_argument("--history", action="store_true", help="include the revision history")
    s.add_argument("--csaf", action="store_true", help="attach the CSAF advisory document")
    s.set_defaults(func=cmd_vuln)

    s = sub.add_parser("kb", help="which CVEs/products a KB fixes, supersedence, restart, fixed builds; --downloads for packages")
    _global_options(s, suppress=True)
    s.add_argument("kb", help="KB5068861 or 5068861")
    _add_doc_selection(s, recent_help="search the N most recent documents (default 3)")
    s.add_argument("--downloads", action="store_true", help="also resolve Update Catalog packages for the KB")
    _add_catalog_filters(s)
    s.set_defaults(func=cmd_kb)

    s = sub.add_parser("kbs", help="every KB in a document with its CVEs and products")
    _global_options(s, suppress=True)
    _add_doc_selection(s)
    s.add_argument("--product", metavar="REGEX")
    s.set_defaults(func=cmd_kbs)

    s = sub.add_parser("products", help="product tree (IDs, names, families, CPEs)")
    _global_options(s, suppress=True)
    s.add_argument("pattern", nargs="?", help="regex on product name/family, or an exact product ID")
    s.add_argument("--family", help="exact family name, e.g. Windows")
    _add_doc_selection(s)
    s.set_defaults(func=cmd_products)

    s = sub.add_parser("product", help="vulnerabilities and KBs affecting products matching a pattern")
    _global_options(s, suppress=True)
    s.add_argument("pattern", help="regex, e.g. 'Windows Server 2022' or 'Windows 11 Version 24H2 for x64'")
    _add_doc_selection(s)
    s.add_argument("--exploited", action="store_true")
    s.add_argument("--severity", choices=["Critical", "Important", "Moderate", "Low"])
    s.set_defaults(func=cmd_product)

    s = sub.add_parser("csaf", help="CSAF advisory or VEX document for a CVE (GET /csaf/{path})")
    _global_options(s, suppress=True)
    s.add_argument("cve", nargs="?", help="CVE number")
    s.add_argument("--vex", action="store_true", help="VEX document instead of the advisory")
    s.add_argument("--year", help="directory year when it differs from the CVE year")
    s.add_argument("--path", help="raw path under /csaf/, e.g. advisories/2025/msrc_cve-2025-62215.json or advisories/index.txt")
    s.set_defaults(func=cmd_csaf)

    s = sub.add_parser("csaf-index", help="CSAF directory listing (index.txt) or change log (changes.csv)")
    _global_options(s, suppress=True)
    s.add_argument("--vex", action="store_true")
    s.add_argument("--changes", action="store_true", help="changes.csv instead of index.txt")
    s.add_argument("--since", metavar="DATE", help="with --changes: only entries changed on/after DATE")
    s.add_argument("--year", help="with index: only this directory year")
    s.add_argument("--limit", type=int)
    s.set_defaults(func=cmd_csaf_index)

    s = sub.add_parser("csaf-provider", help="CSAF provider-metadata.json")
    _global_options(s, suppress=True)
    s.set_defaults(func=cmd_csaf_provider)

    s = sub.add_parser("downloads", help="Update Catalog packages for a KB or query: URL, size, SHA1, SHA256, install command")
    _global_options(s, suppress=True)
    s.add_argument("query", help="KB number (KB5068861) or free-text catalog query")
    _add_catalog_filters(s)
    s.set_defaults(func=cmd_downloads)

    s = sub.add_parser("find-fix", help="CVE or KB -> KB, fixed builds, catalog package, URL, size, SHA1/SHA256, install command")
    _global_options(s, suppress=True)
    s.add_argument("query", help="CVE-2025-62215 or KB5068861")
    s.add_argument("--product", metavar="REGEX", help="MSRC product name to pick, e.g. 'Windows 11 Version 24H2'")
    s.add_argument("--arch", default="x64", help="x64 (default), arm64, x86, or '' for all")
    s.add_argument("--id", metavar="DOC", help="document ID or year to search instead of auto-resolving")
    s.add_argument("--no-verify", action="store_true", help="skip the HEAD existence/size check per file")
    s.add_argument("--no-prefetch", action="store_true", help="omit the BigFix prefetch line")
    s.add_argument("--max-packages", type=int, default=5)
    s.add_argument("--max-kbs", type=int, default=3)
    s.set_defaults(func=cmd_find_fix)

    s = sub.add_parser("tool", help="call an msrc_* tool by name (what the MCP server / Claude adapter expose)")
    _global_options(s, suppress=True)
    s.add_argument("name", nargs="?", help="msrc_find_fix | msrc_vulnerability | msrc_kb | msrc_search | msrc_verify_url")
    s.add_argument("--json", metavar="OBJECT", help="arguments as a JSON object")
    s.add_argument("--arg", action="append", metavar="KEY=VALUE", help="single argument (value parsed as JSON when possible)")
    s.add_argument("--list", action="store_true", help="list tools with their schemas")
    s.set_defaults(func=cmd_tool)

    s = sub.add_parser("catalog", help="raw Update Catalog operations")
    _global_options(s, suppress=True)
    cs = s.add_subparsers(dest="catalog_cmd", metavar="OP")
    cs.required = True
    c = cs.add_parser("search", help="Search.aspx results")
    _global_options(c, suppress=True)
    c.add_argument("query")
    c.add_argument("--page", type=int, default=0, help="zero-based page (25 rows per page)")
    c.add_argument("--all", action="store_true", help="fetch every page")
    c.add_argument("--max-pages", type=int, default=10)
    c = cs.add_parser("details", help="ScopedViewInline.aspx details for an update ID")
    _global_options(c, suppress=True)
    c.add_argument("update_id")
    c = cs.add_parser("files", help="DownloadDialog.aspx file list for an update ID")
    _global_options(c, suppress=True)
    c.add_argument("update_id")
    c.add_argument("--verify", action="store_true")
    s.set_defaults(func=cmd_catalog)

    s = sub.add_parser("verify", help="check that download URLs exist (HEAD); optional hash verification")
    _global_options(s, suppress=True)
    s.add_argument("url", nargs="+")
    s.add_argument("--hash", action="store_true", help="download and compute SHA1/SHA256")
    s.add_argument("--save-dir", metavar="DIR")
    s.add_argument("--expect-sha1")
    s.add_argument("--expect-sha256")
    s.add_argument("--expect-size", type=int)
    s.set_defaults(func=cmd_verify)

    s = sub.add_parser("install-command", help="silent install command line for a package file name or URL")
    _global_options(s, suppress=True)
    s.add_argument("file")
    s.add_argument("--title", help="update title (improves product-specific heuristics)")
    s.add_argument("--allow-restart", action="store_true")
    s.add_argument("--log-path")
    s.set_defaults(func=cmd_install_command)

    s = sub.add_parser("metadata", help="OData $metadata (XML)")
    _global_options(s, suppress=True)
    s.set_defaults(func=cmd_metadata)
    s = sub.add_parser("service", help="OData service document")
    _global_options(s, suppress=True)
    s.set_defaults(func=cmd_service)
    s = sub.add_parser("swagger", help="the API's swagger.json (or --summary of its operations)")
    _global_options(s, suppress=True)
    s.add_argument("--summary", action="store_true")
    s.set_defaults(func=cmd_swagger)

    s = sub.add_parser("api", help="raw GET of any path under the API base, e.g. \"updates('2025-Nov')\"")
    _global_options(s, suppress=True)
    s.add_argument("path")
    s.add_argument("--param", action="append", metavar="KEY=VALUE", help="query parameter, e.g. '$orderby=CurrentReleaseDate desc'")
    s.set_defaults(func=cmd_api)

    s = sub.add_parser("cache", help="inspect or clear the on-disk cache")
    _global_options(s, suppress=True)
    s.add_argument("cache_cmd", choices=["info", "clear"], nargs="?", default="info")
    s.set_defaults(func=cmd_cache)
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    level = logging.WARNING - 10 * min(args.verbose, 2)
    logging.basicConfig(level=level, format="%(levelname)s %(name)s: %(message)s", stream=sys.stderr)
    ctx = Context(args)
    try:
        args.func(ctx, args)
    except HttpError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 3
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130
    except BrokenPipeError:
        return 0
    return 0
