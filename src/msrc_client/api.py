"""Client for the MSRC CVRF v3.0 REST API and the MSRC CSAF distribution.

Endpoints (from https://api.msrc.microsoft.com/cvrf/v3.0/swagger/v3/swagger.json,
a copy is in reference/swagger.json), with the behaviour observed on 2026-12-12:

    GET /updates                      all security update summaries (OData entity set "Updates")
    GET /updates('{key}')             summaries by key: document ID (yyyy-mmm), CVE number, or year (yyyy)
    GET /cvrf/{id}                    one CVRF document; JSON or XML by Accept header
    GET /csaf/{path}                  CSAF files; {path} is a catch-all such as
                                      advisories/2025/msrc_cve-2025-62215.json
    GET /$metadata                    OData EDMX for the Update entity
    GET /                             OData service document

OData query options that work on /updates: ``$filter`` with comparison operators
on ``InitialReleaseDate`` / ``CurrentReleaseDate``, ``$orderby``, ``$skip``.
``$top`` (500), ``$select`` (403), ``$count`` (400), ``$search`` (400) and string
functions in ``$filter`` (500) are rejected by the server, so this client applies
those client-side.
"""
from __future__ import annotations

import csv
import io
import logging
import re
from datetime import datetime, timezone
from typing import Any, Iterable, Optional

from .http import HttpClient, HttpError, HttpResponse

log = logging.getLogger("msrc_client.api")

DEFAULT_BASE_URL = "https://api.msrc.microsoft.com/cvrf/v3.0"
CSAF_BASE_URL = "https://msrc.microsoft.com/csaf"
SWAGGER_URL = "https://api.msrc.microsoft.com/cvrf/v3.0/swagger/v3/swagger.json"
SWAGGER_UI_URL = "https://api.msrc.microsoft.com/cvrf/v3.0/swagger/index.html"

ACCEPT = {"json": "application/json", "xml": "application/xml"}
CSAF_KINDS = ("advisories", "vex")

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.I)
DOC_ID_RE = re.compile(r"^(\d{4})-([A-Za-z]{3})$|^([A-Za-z]{3})-(\d{4})$")
YEAR_RE = re.compile(r"^\d{4}$")
MONTHS = {m: i for i, m in enumerate(["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"], 1)}

# Large documents change rarely; summaries change on every monthly release.
TTL_DOCUMENT = 24 * 3600
TTL_SUMMARY = 6 * 3600
TTL_LISTING = 3600


class MsrcApi:
    def __init__(self, http: HttpClient, *, base_url: str = DEFAULT_BASE_URL, csaf_base_url: str = CSAF_BASE_URL,
                 api_key: Optional[str] = None):
        self.http = http
        self.base_url = base_url.rstrip("/")
        self.csaf_base_url = csaf_base_url.rstrip("/")
        # v3.0 does not require a key. The header is still accepted, so an
        # operator may supply one for compatibility with older deployments.
        self.api_key = api_key

    # -- low level -----------------------------------------------------------
    def _headers(self) -> dict[str, str]:
        return {"api-key": self.api_key} if self.api_key else {}

    def raw(self, path: str, *, params: Optional[dict[str, Any]] = None, fmt: str = "json",
            cache_ttl: Optional[float] = TTL_SUMMARY, use_cache: bool = True) -> HttpResponse:
        """GET any path under the API base. ``path`` may include its own query string."""
        url = path if path.startswith(("http://", "https://")) else f"{self.base_url}/{path.lstrip('/')}"
        return self.http.get(url, params=params, accept=ACCEPT.get(fmt, fmt), headers=self._headers(),
                             cache_ttl=cache_ttl, use_cache=use_cache)

    @staticmethod
    def _decode(resp: HttpResponse, fmt: str) -> Any:
        if fmt == "json":
            try:
                return resp.json()
            except ValueError:
                raise HttpError(f"Expected JSON from {resp.url} but got {resp.content_type or 'unknown'}: "
                                f"{resp.text()[:200]!r}", status=resp.status, url=resp.url, body=resp.body)
        return resp.text()

    # -- updates --------------------------------------------------------------
    def updates(self, *, odata_filter: Optional[str] = None, orderby: Optional[str] = None,
                skip: Optional[int] = None, fmt: str = "json", extra: Optional[dict[str, str]] = None) -> Any:
        """GET /updates with the OData options the server supports."""
        params: dict[str, Any] = {}
        if odata_filter:
            params["$filter"] = odata_filter
        if orderby:
            params["$orderby"] = orderby
        if skip is not None:
            params["$skip"] = int(skip)
        if extra:
            params.update(extra)
        resp = self.raw("updates", params=params or None, fmt=fmt, cache_ttl=TTL_SUMMARY)
        return self._decode(resp, fmt)

    def update(self, key: str, fmt: str = "json") -> Any:
        """GET /updates('{key}'): key is a document ID, a CVE number or a year."""
        key = key.strip()
        resp = self.raw(f"updates('{key}')", fmt=fmt, cache_ttl=TTL_SUMMARY)
        return self._decode(resp, fmt)

    def update_summaries(self, key: Optional[str] = None, **kw: Any) -> list[dict[str, Any]]:
        data = self.update(key) if key else self.updates(**kw)
        return list(data.get("value", [])) if isinstance(data, dict) else []

    def list_updates(self, *, year: Optional[str] = None, since: Optional[datetime] = None,
                     until: Optional[datetime] = None, date_field: str = "InitialReleaseDate",
                     odata_filter: Optional[str] = None, orderby: Optional[str] = None,
                     skip: Optional[int] = None, newest_first: bool = True) -> list[dict[str, Any]]:
        """Summaries with server-side date filtering where possible, sorted client-side."""
        filters = [odata_filter] if odata_filter else []
        if since:
            filters.append(f"{date_field} ge {_odata_dt(since)}")
        if until:
            filters.append(f"{date_field} le {_odata_dt(until)}")
        if year:
            rows = self.update_summaries(str(year))
            if filters:
                rows = [r for r in rows if _in_range(r.get(date_field), since, until)]
        else:
            rows = self.update_summaries(odata_filter=" and ".join(filters) or None, orderby=orderby, skip=skip)
        if orderby is None:
            rows.sort(key=lambda r: _parse_dt(r.get("InitialReleaseDate")) or datetime.min.replace(tzinfo=timezone.utc),
                      reverse=newest_first)
        return rows

    def resolve_document_ids(self, key: str) -> list[str]:
        """Document IDs for a CVE, year or document ID key (newest first)."""
        rows = self.update_summaries(key)
        rows.sort(key=lambda r: _parse_dt(r.get("InitialReleaseDate")) or datetime.min.replace(tzinfo=timezone.utc), reverse=True)
        return [r["ID"] for r in rows if r.get("ID")]

    def recent_document_ids(self, count: int = 3) -> list[str]:
        return [r["ID"] for r in self.list_updates()[: max(1, count)] if r.get("ID")]

    # -- documents ------------------------------------------------------------
    def cvrf(self, doc_id: str, fmt: str = "json") -> Any:
        """GET /cvrf/{id}: the full CVRF document as a dict (json) or XML text (xml)."""
        resp = self.raw(f"cvrf/{doc_id.strip()}", fmt=fmt, cache_ttl=TTL_DOCUMENT)
        return self._decode(resp, fmt)

    def csaf(self, path: str, fmt: str = "json") -> Any:
        """GET /csaf/{path} through the API host. ``path`` like advisories/2025/msrc_cve-2025-62215.json."""
        resp = self.raw(f"csaf/{path.lstrip('/')}", fmt=fmt, cache_ttl=TTL_DOCUMENT)
        if path.endswith(".json") and fmt == "json":
            return self._decode(resp, "json")
        return resp.text()

    def csaf_path(self, cve: str, kind: str = "advisories", year: Optional[str] = None) -> str:
        cve = cve.strip().upper()
        if not CVE_RE.match(cve):
            raise ValueError(f"not a CVE id: {cve}")
        y = year or cve.split("-")[1]
        return f"{kind}/{y}/msrc_{cve.lower()}.json"

    def csaf_document(self, cve: str, kind: str = "advisories", year: Optional[str] = None) -> dict[str, Any]:
        """A CSAF advisory (kind=advisories) or VEX (kind=vex) document for a CVE.

        The directory year is usually the CVE year; when it is not (older VEX
        files are filed by publication year) the index is consulted.
        """
        if kind not in CSAF_KINDS:
            raise ValueError(f"kind must be one of {CSAF_KINDS}")
        try:
            return self.csaf(self.csaf_path(cve, kind, year))
        except HttpError as exc:
            if exc.status != 404 or year:
                raise
        name = f"msrc_{cve.strip().lower()}.json"
        for entry in self.csaf_index(kind):
            if entry.endswith("/" + name):
                return self.csaf(f"{kind}/{entry}")
        raise HttpError(f"No CSAF {kind} document found for {cve}", status=404)

    def csaf_index(self, kind: str = "advisories") -> list[str]:
        """Paths (year/msrc_cve-....json) listed in {kind}/index.txt on msrc.microsoft.com."""
        resp = self.http.get(f"{self.csaf_base_url}/{kind}/index.txt", cache_ttl=TTL_LISTING)
        return [line.strip() for line in resp.text().splitlines() if line.strip()]

    def csaf_changes(self, kind: str = "advisories") -> list[dict[str, str]]:
        """Rows of {kind}/changes.csv: path and last-change timestamp, newest first as served."""
        resp = self.http.get(f"{self.csaf_base_url}/{kind}/changes.csv", cache_ttl=TTL_LISTING)
        rows = []
        for rec in csv.reader(io.StringIO(resp.text())):
            if len(rec) >= 2:
                rows.append({"path": rec[0], "changed": rec[1]})
        return rows

    def csaf_provider_metadata(self) -> dict[str, Any]:
        return self.http.get(f"{self.csaf_base_url}/provider-metadata.json", cache_ttl=TTL_LISTING).json()

    # -- OData plumbing ------------------------------------------------------
    def metadata(self) -> str:
        return self.raw("$metadata", fmt="xml", cache_ttl=TTL_DOCUMENT).text()

    def service_document(self, fmt: str = "json") -> Any:
        return self._decode(self.raw("", fmt=fmt, cache_ttl=TTL_DOCUMENT), fmt)

    def swagger(self) -> dict[str, Any]:
        return self.http.get(SWAGGER_URL, cache_ttl=TTL_DOCUMENT).json()


# -- helpers ---------------------------------------------------------------
def classify_key(key: str) -> str:
    """'cve', 'year', 'document' or 'unknown' for an /updates('{key}') key."""
    k = key.strip()
    if CVE_RE.match(k):
        return "cve"
    if YEAR_RE.match(k):
        return "year"
    if DOC_ID_RE.match(k):
        return "document"
    return "unknown"


def _odata_dt(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_dt(value: Any) -> Optional[datetime]:
    if not value or not isinstance(value, str):
        return None
    v = value.strip()
    if v.endswith("Z"):
        v = v[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(v)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def parse_user_date(text: str) -> datetime:
    """Accept YYYY-MM-DD, full ISO timestamps, or relative forms like 30d / 6m / 2y."""
    t = text.strip()
    m = re.fullmatch(r"(\d+)\s*([dwmy])", t, re.I)
    if m:
        n, unit = int(m.group(1)), m.group(2).lower()
        days = {"d": 1, "w": 7, "m": 30, "y": 365}[unit] * n
        from datetime import timedelta
        return datetime.now(timezone.utc) - timedelta(days=days)
    dt = _parse_dt(t if "T" in t else t + "T00:00:00+00:00")
    if dt is None:
        raise ValueError(f"unrecognised date: {text!r} (use YYYY-MM-DD or e.g. 90d, 6m)")
    return dt


def _in_range(value: Any, since: Optional[datetime], until: Optional[datetime]) -> bool:
    dt = _parse_dt(value)
    if dt is None:
        return False
    if since and dt < since:
        return False
    if until and dt > until:
        return False
    return True


def sort_document_ids(ids: Iterable[str], newest_first: bool = True) -> list[str]:
    """Sort IDs like 2025-Nov / 2018-FEB / Dec-2026 chronologically without a network call."""
    def key(doc_id: str) -> tuple[int, int]:
        m = DOC_ID_RE.match(doc_id)
        if not m:
            return (0, 0)
        year = m.group(1) or m.group(4)
        mon = (m.group(2) or m.group(3)).lower()
        return (int(year), MONTHS.get(mon, 0))
    return sorted(ids, key=key, reverse=newest_first)
