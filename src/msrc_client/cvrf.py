"""Helpers for the JSON form of an MSRC CVRF document.

The JSON serialisation replaces the CVRF ``Type`` attribute strings with
integers. The maps below were produced by aligning the JSON and XML forms of
2025-Nov on 2026-12-12 (see reference/cvrf-json.md); values marked
"unverified" come from the CVRF 1.1 enumeration order and were not seen in
live data.
"""
from __future__ import annotations

import html
import re
from dataclasses import dataclass, field
from typing import Any, Iterable, Iterator, Optional

NOTE_TYPES = {0: "General", 1: "Details", 2: "Description", 3: "Summary", 4: "FAQ",
              5: "Legal Disclaimer", 6: "Other", 7: "Tag", 8: "CNA"}
THREAT_TYPES = {0: "Impact", 1: "Exploit Status", 2: "Target Set", 3: "Severity"}
REMEDIATION_TYPES = {0: "Workaround", 1: "Mitigation", 2: "Vendor Fix", 3: "Release Notes",
                     4: "None Available", 5: "Will Not Fix", 6: "Known Issue"}
# Only 3 ("Known Affected") has been observed in MSRC data.
PRODUCT_STATUS_TYPES = {3: "Known Affected"}
DOCUMENT_STATUS = {0: "Draft", 1: "Interim", 2: "Final"}
BRANCH_TYPES = {0: "Vendor", 1: "Product Family", 2: "Product Name", 3: "Product Version",
                4: "Patch Level", 5: "Service Pack", 6: "Architecture", 7: "Language",
                8: "Legacy", 9: "Specification"}
SEVERITY_ORDER = {"critical": 4, "important": 3, "moderate": 2, "low": 1}

_TAG_RE = re.compile(r"<[^>]+>")
_WS_RE = re.compile(r"\s+")
_KB_RE = re.compile(r"^(?:KB)?(\d{6,8})$", re.I)
_URL_KB_RE = re.compile(r"(?:KB|help/)(\d{6,8})", re.I)


def text(value: Any) -> str:
    """CVRF JSON wraps most strings as {"Value": "..."}; unwrap defensively."""
    if value is None:
        return ""
    if isinstance(value, dict):
        return str(value.get("Value", "") or "")
    return str(value)


def strip_html(value: str) -> str:
    if not value:
        return ""
    s = re.sub(r"</(p|div|li|br|h\d)>", "\n", value, flags=re.I)
    s = re.sub(r"<br\s*/?>", "\n", s, flags=re.I)
    s = _TAG_RE.sub("", s)
    s = html.unescape(s)
    lines = [_WS_RE.sub(" ", ln).strip() for ln in s.splitlines()]
    return "\n".join(ln for ln in lines if ln)


def normalize_kb(value: str) -> Optional[str]:
    """'KB5068861' / '5068861' -> '5068861'; None when it is not a KB number."""
    if not value:
        return None
    m = _KB_RE.match(value.strip())
    return m.group(1) if m else None


def label(mapping: dict[int, str], code: Any) -> str:
    try:
        return mapping.get(int(code), f"Unknown({code})")
    except (TypeError, ValueError):
        return str(code)


@dataclass
class Product:
    product_id: str
    name: str
    cpe: str = ""
    family: str = ""

    def to_dict(self) -> dict[str, Any]:
        d = {"product_id": self.product_id, "name": self.name}
        if self.family:
            d["family"] = self.family
        if self.cpe:
            d["cpe"] = self.cpe
        return d


@dataclass
class Remediation:
    type_code: int
    type: str
    subtype: str
    description: str
    kb: Optional[str]
    url: str
    supersedence: Optional[str]
    restart_required: Optional[str]
    fixed_build: Optional[str]
    product_ids: list[str]
    affected_files: list[Any] = field(default_factory=list)
    date: Optional[str] = None

    def to_dict(self, doc: Optional["CvrfDocument"] = None) -> dict[str, Any]:
        d: dict[str, Any] = {"type": self.type, "type_code": self.type_code}
        if self.subtype:
            d["subtype"] = self.subtype
        if self.kb:
            d["kb"] = self.kb
        elif self.description:
            d["description"] = self.description
        if self.url:
            d["url"] = self.url
        if self.supersedence:
            d["supersedence"] = self.supersedence
        if self.restart_required:
            d["restart_required"] = self.restart_required
        if self.fixed_build:
            d["fixed_build"] = self.fixed_build
        if self.date:
            d["date"] = self.date
        d["product_ids"] = list(self.product_ids)
        if doc is not None:
            d["products"] = [doc.product_name(p) for p in self.product_ids]
        if self.affected_files:
            d["affected_files"] = self.affected_files
        return d


class Vulnerability:
    """Thin view over one element of ``Vulnerability[]``."""

    def __init__(self, raw: dict[str, Any], doc: "CvrfDocument"):
        self.raw = raw
        self.doc = doc

    # -- identity -----------------------------------------------------------
    @property
    def cve(self) -> str:
        return str(self.raw.get("CVE") or "")

    @property
    def title(self) -> str:
        return text(self.raw.get("Title"))

    @property
    def ordinal(self) -> str:
        return str(self.raw.get("Ordinal") or "")

    @property
    def cwe(self) -> list[dict[str, str]]:
        return [{"id": c.get("ID", ""), "name": text(c)} for c in self.raw.get("CWE") or []]

    # -- notes --------------------------------------------------------------
    def notes(self, type_code: Optional[int] = None) -> list[dict[str, Any]]:
        out = []
        for n in self.raw.get("Notes") or []:
            if type_code is not None and n.get("Type") != type_code:
                continue
            out.append({"type": label(NOTE_TYPES, n.get("Type")), "title": n.get("Title", ""),
                        "ordinal": n.get("Ordinal", ""), "value": text(n)})
        return out

    @property
    def description(self) -> str:
        return strip_html("\n".join(n["value"] for n in self.notes(2)))

    @property
    def faq(self) -> list[str]:
        return [strip_html(n["value"]) for n in self.notes(4) if n["value"]]

    @property
    def tags(self) -> list[str]:
        return [n["value"] or n["title"] for n in self.notes(7)]

    @property
    def cna(self) -> str:
        vals = [n["value"] or n["title"] for n in self.notes(8)]
        return vals[0] if vals else ""

    @property
    def customer_action_required(self) -> Optional[str]:
        for n in self.notes(6):
            if n["title"].lower().startswith("customer action"):
                return n["value"]
        return None

    # -- products / threats -------------------------------------------------
    @property
    def affected_product_ids(self) -> list[str]:
        ids: list[str] = []
        for st in self.raw.get("ProductStatuses") or []:
            for pid in st.get("ProductID") or []:
                if pid not in ids:
                    ids.append(pid)
        return ids

    def product_statuses(self) -> list[dict[str, Any]]:
        return [{"type": label(PRODUCT_STATUS_TYPES, st.get("Type")), "type_code": st.get("Type"),
                 "product_ids": list(st.get("ProductID") or [])} for st in self.raw.get("ProductStatuses") or []]

    def threats(self, type_code: Optional[int] = None) -> list[dict[str, Any]]:
        out = []
        for t in self.raw.get("Threats") or []:
            if type_code is not None and t.get("Type") != type_code:
                continue
            out.append({"type": label(THREAT_TYPES, t.get("Type")), "value": text(t.get("Description")),
                        "product_ids": list(t.get("ProductID") or [])})
        return out

    def _by_product(self, type_code: int) -> dict[str, str]:
        m: dict[str, str] = {}
        for t in self.threats(type_code):
            for pid in t["product_ids"] or ["*"]:
                m[pid] = t["value"]
        return m

    @property
    def severity_by_product(self) -> dict[str, str]:
        return self._by_product(3)

    @property
    def impact_by_product(self) -> dict[str, str]:
        return self._by_product(0)

    @property
    def max_severity(self) -> str:
        vals = set(self.severity_by_product.values())
        return max(vals, key=lambda s: SEVERITY_ORDER.get(s.lower(), 0)) if vals else ""

    @property
    def impacts(self) -> list[str]:
        return sorted({v for v in self.impact_by_product.values() if v})

    @property
    def exploit_status(self) -> dict[str, str]:
        """'Publicly Disclosed:No;Exploited:Yes;Latest Software Release:...' -> dict."""
        out: dict[str, str] = {}
        for t in self.threats(1):
            for part in t["value"].split(";"):
                if ":" in part:
                    k, v = part.split(":", 1)
                    out[k.strip().lower().replace(" ", "_")] = v.strip()
        return out

    @property
    def exploited(self) -> Optional[bool]:
        v = self.exploit_status.get("exploited")
        return None if v is None else v.lower() == "yes"

    @property
    def publicly_disclosed(self) -> Optional[bool]:
        v = self.exploit_status.get("publicly_disclosed")
        return None if v is None else v.lower() == "yes"

    def cvss(self) -> list[dict[str, Any]]:
        out = []
        for s in self.raw.get("CVSSScoreSets") or []:
            out.append({"base_score": s.get("BaseScore"), "temporal_score": s.get("TemporalScore"),
                        "environmental_score": s.get("EnvironmentalScore"), "vector": s.get("Vector", ""),
                        "product_ids": list(s.get("ProductID") or [])})
        return out

    @property
    def max_base_score(self) -> Optional[float]:
        scores = [s["base_score"] for s in self.cvss() if isinstance(s.get("base_score"), (int, float))]
        return max(scores) if scores else None

    # -- remediations -------------------------------------------------------
    def remediations(self) -> list[Remediation]:
        out = []
        for r in self.raw.get("Remediations") or []:
            desc = text(r.get("Description"))
            kb = normalize_kb(desc)
            if kb is None and r.get("Type") == 3:  # Release Notes rows carry the KB in SubType
                kb = normalize_kb(str(r.get("SubType") or ""))
            out.append(Remediation(
                type_code=int(r.get("Type", -1)), type=label(REMEDIATION_TYPES, r.get("Type")),
                subtype=str(r.get("SubType") or ""), description=desc, kb=kb, url=str(r.get("URL") or ""),
                supersedence=str(r.get("Supercedence") or "") or None,
                restart_required=text(r.get("RestartRequired")) or None,
                fixed_build=str(r.get("FixedBuild") or "") or None,
                product_ids=list(r.get("ProductID") or []), affected_files=list(r.get("AffectedFiles") or []),
                date=r.get("Date") if r.get("DateSpecified") else None,
            ))
        return out

    def kb_articles(self) -> list[dict[str, Any]]:
        """Vendor Fix remediations grouped by KB with the matching release-notes URL."""
        groups: dict[str, dict[str, Any]] = {}
        notes: dict[str, str] = {}
        for r in self.remediations():
            if r.type_code == 3 and r.kb:
                notes.setdefault(r.kb, r.url)
            if r.type_code != 2:
                continue
            key = r.kb or r.description or r.url
            g = groups.setdefault(key, {
                "kb": r.kb, "description": r.description if not r.kb else None, "subtype": r.subtype,
                "catalog_url": r.url if "catalog.update.microsoft.com" in r.url else None,
                "url": r.url, "supersedence": r.supersedence, "restart_required": r.restart_required,
                "fixed_builds": [], "product_ids": [], "products": [],
            })
            if r.fixed_build and r.fixed_build not in g["fixed_builds"]:
                g["fixed_builds"].append(r.fixed_build)
            for pid in r.product_ids:
                if pid not in g["product_ids"]:
                    g["product_ids"].append(pid)
                    g["products"].append(self.doc.product_name(pid))
        for key, g in groups.items():
            g["support_url"] = notes.get(g["kb"] or "", None) or (f"https://support.microsoft.com/help/{g['kb']}" if g["kb"] else None)
            if g["description"] is None:
                g.pop("description")
        return list(groups.values())

    def kbs(self) -> list[str]:
        return [g["kb"] for g in self.kb_articles() if g.get("kb")]

    def revision_history(self) -> list[dict[str, str]]:
        return [{"number": str(r.get("Number", "")), "date": str(r.get("Date", "")),
                 "description": strip_html(text(r.get("Description")))} for r in self.raw.get("RevisionHistory") or []]

    def acknowledgments(self) -> list[dict[str, Any]]:
        out = []
        for a in self.raw.get("Acknowledgments") or []:
            out.append({"names": [text(n) for n in a.get("Name") or []],
                        "urls": [u for u in (a.get("URL") or []) if u]})
        return out

    # -- predicates ---------------------------------------------------------
    def affects_product(self, product_ids: Iterable[str]) -> bool:
        wanted = set(product_ids)
        return bool(wanted & set(self.affected_product_ids))

    def has_kb(self, kb: str) -> bool:
        k = normalize_kb(kb) or kb
        return any(r.kb == k for r in self.remediations())

    # -- views --------------------------------------------------------------
    def summary(self) -> dict[str, Any]:
        return {
            "cve": self.cve, "title": self.title, "severity": self.max_severity, "impact": ", ".join(self.impacts),
            "base_score": self.max_base_score, "exploited": self.exploit_status.get("exploited"),
            "publicly_disclosed": self.exploit_status.get("publicly_disclosed"),
            "kbs": self.kbs(), "products": len(self.affected_product_ids), "tag": ", ".join(self.tags),
        }

    def to_dict(self, *, include_products: bool = True, include_faq: bool = True,
                include_remediations: bool = True, include_history: bool = False) -> dict[str, Any]:
        d: dict[str, Any] = {
            "document_id": self.doc.id, "cve": self.cve, "title": self.title, "cna": self.cna,
            "tags": self.tags, "cwe": self.cwe, "description": self.description,
            "severity": self.max_severity, "impacts": self.impacts, "max_base_score": self.max_base_score,
            "exploit_status": self.exploit_status, "customer_action_required": self.customer_action_required,
        }
        if include_faq:
            d["faq"] = self.faq
        if include_products:
            sev, imp = self.severity_by_product, self.impact_by_product
            cvss_by: dict[str, dict[str, Any]] = {}
            for s in self.cvss():
                for pid in s["product_ids"]:
                    cvss_by[pid] = s
            d["affected_products"] = [{
                "product_id": pid, "name": self.doc.product_name(pid), "family": self.doc.product_family(pid),
                "severity": sev.get(pid, sev.get("*", "")), "impact": imp.get(pid, imp.get("*", "")),
                "base_score": cvss_by.get(pid, {}).get("base_score"), "vector": cvss_by.get(pid, {}).get("vector", ""),
                "kbs": [g["kb"] for g in self.kb_articles() if pid in g["product_ids"] and g.get("kb")],
            } for pid in self.affected_product_ids]
        if include_remediations:
            d["kb_articles"] = self.kb_articles()
            d["remediations"] = [r.to_dict(self.doc) for r in self.remediations()]
        d["acknowledgments"] = self.acknowledgments()
        if include_history:
            d["revision_history"] = self.revision_history()
        return d


class CvrfDocument:
    def __init__(self, data: dict[str, Any]):
        if not isinstance(data, dict) or "Vulnerability" not in data:
            raise ValueError("not a CVRF JSON document (no Vulnerability array)")
        self.raw = data
        self._products: dict[str, Product] = {}
        self._families: dict[str, list[str]] = {}
        self._index_products()

    # -- document level -----------------------------------------------------
    @property
    def tracking(self) -> dict[str, Any]:
        return self.raw.get("DocumentTracking") or {}

    @property
    def id(self) -> str:
        return text((self.tracking.get("Identification") or {}).get("ID"))

    @property
    def alias(self) -> str:
        return text((self.tracking.get("Identification") or {}).get("Alias"))

    @property
    def title(self) -> str:
        return text(self.raw.get("DocumentTitle"))

    @property
    def status(self) -> str:
        return label(DOCUMENT_STATUS, self.tracking.get("Status"))

    @property
    def initial_release_date(self) -> str:
        return str(self.tracking.get("InitialReleaseDate") or "")

    @property
    def current_release_date(self) -> str:
        return str(self.tracking.get("CurrentReleaseDate") or "")

    def document_notes(self) -> list[dict[str, Any]]:
        return [{"type": label(NOTE_TYPES, n.get("Type")), "title": n.get("Title", ""),
                 "value": strip_html(text(n))} for n in self.raw.get("DocumentNotes") or []]

    def summary(self) -> dict[str, Any]:
        vulns = list(self.vulnerabilities())
        sev: dict[str, int] = {}
        for v in vulns:
            s = v.max_severity or "Unrated"
            sev[s] = sev.get(s, 0) + 1
        return {
            "id": self.id, "alias": self.alias, "title": self.title, "status": self.status,
            "initial_release_date": self.initial_release_date, "current_release_date": self.current_release_date,
            "revision": str((self.tracking.get("RevisionHistory") or [{}])[-1].get("Number", "")),
            "vulnerabilities": len(vulns), "exploited": sum(1 for v in vulns if v.exploited),
            "publicly_disclosed": sum(1 for v in vulns if v.publicly_disclosed),
            "severity_counts": sev, "products": len(self._products), "families": sorted(self._families),
            "kbs": sorted({kb for v in vulns for kb in v.kbs()}),
        }

    # -- products -----------------------------------------------------------
    def _index_products(self) -> None:
        tree = self.raw.get("ProductTree") or {}
        for fp in tree.get("FullProductName") or []:
            pid = str(fp.get("ProductID", ""))
            if pid:
                self._products[pid] = Product(pid, text(fp), str(fp.get("CPE") or ""))

        def walk(branch: dict[str, Any], family: str) -> None:
            name = str(branch.get("Name") or "")
            btype = branch.get("Type")
            fam = name if btype == 1 else family
            for item in branch.get("Items") or []:
                if "ProductID" in item:
                    pid = str(item["ProductID"])
                    prod = self._products.get(pid)
                    if prod is None:
                        prod = self._products[pid] = Product(pid, text(item))
                    if fam and not prod.family:
                        prod.family = fam
                    self._families.setdefault(fam or "(none)", []).append(pid)
                else:
                    walk(item, fam)

        for b in tree.get("Branch") or []:
            walk(b, "")

    @property
    def products(self) -> dict[str, Product]:
        return self._products

    def product_name(self, product_id: str) -> str:
        p = self._products.get(str(product_id))
        return p.name if p else f"(unknown product {product_id})"

    def product_family(self, product_id: str) -> str:
        p = self._products.get(str(product_id))
        return p.family if p else ""

    def families(self) -> dict[str, list[Product]]:
        return {f: [self._products[p] for p in pids] for f, pids in self._families.items()}

    def find_products(self, pattern: str) -> list[Product]:
        """Products whose ID equals ``pattern`` or whose name/family matches it (regex, case-insensitive)."""
        if pattern in self._products:
            return [self._products[pattern]]
        try:
            rx = re.compile(pattern, re.I)
        except re.error:
            rx = re.compile(re.escape(pattern), re.I)
        return [p for p in self._products.values() if rx.search(p.name) or (p.family and rx.search(p.family))]

    # -- vulnerabilities ------------------------------------------------------
    def vulnerabilities(self) -> Iterator[Vulnerability]:
        for raw in self.raw.get("Vulnerability") or []:
            yield Vulnerability(raw, self)

    def find_cve(self, cve: str) -> Optional[Vulnerability]:
        want = cve.strip().upper()
        for v in self.vulnerabilities():
            if v.cve.upper() == want:
                return v
        return None

    def find_by_kb(self, kb: str) -> list[Vulnerability]:
        return [v for v in self.vulnerabilities() if v.has_kb(kb)]

    def find_by_product(self, pattern: str) -> tuple[list[Product], list[Vulnerability]]:
        prods = self.find_products(pattern)
        ids = {p.product_id for p in prods}
        return prods, [v for v in self.vulnerabilities() if v.affects_product(ids)]

    def kb_index(self) -> dict[str, dict[str, Any]]:
        """Every KB in the document -> CVEs, products, supersedence, restart, fixed builds, URLs."""
        idx: dict[str, dict[str, Any]] = {}
        for v in self.vulnerabilities():
            for g in v.kb_articles():
                if not g.get("kb"):
                    continue
                e = idx.setdefault(g["kb"], {
                    "kb": g["kb"], "document_id": self.id, "subtype": g["subtype"], "catalog_url": g["catalog_url"],
                    "support_url": g["support_url"], "supersedence": g["supersedence"],
                    "restart_required": g["restart_required"], "fixed_builds": [], "cves": [],
                    "max_severity": "", "exploited_cves": [], "product_ids": [], "products": [],
                })
                e["cves"].append(v.cve)
                if v.exploited:
                    e["exploited_cves"].append(v.cve)
                if SEVERITY_ORDER.get(v.max_severity.lower(), 0) > SEVERITY_ORDER.get(e["max_severity"].lower(), 0):
                    e["max_severity"] = v.max_severity
                for fb in g["fixed_builds"]:
                    if fb not in e["fixed_builds"]:
                        e["fixed_builds"].append(fb)
                for pid, name in zip(g["product_ids"], g["products"]):
                    if pid not in e["product_ids"]:
                        e["product_ids"].append(pid)
                        e["products"].append(name)
        return idx
