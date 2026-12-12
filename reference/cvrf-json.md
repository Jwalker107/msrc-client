# CVRF document: JSON field map

`GET /cvrf/{id}` with `Accept: application/json`. Top-level keys:

| Key | Content |
| --- | --- |
| `DocumentTitle`, `DocumentType` | `{"Value": "..."}` |
| `DocumentPublisher` | `ContactDetails`, `IssuingAuthority`, `Type` |
| `DocumentTracking` | `Identification.ID/Alias`, `Status` (int), `Version`, `RevisionHistory[]`, `InitialReleaseDate`, `CurrentReleaseDate` |
| `DocumentNotes[]` | `Title`, `Type` (int), `Ordinal`, `Value` (HTML). Type 1 = release notes, 5 = legal disclaimer |
| `ProductTree` | `Branch[]` (nested `Items`, `Type`, `Name`) and `FullProductName[]` (`ProductID`, `Value`, `CPE`) |
| `Vulnerability[]` | one entry per CVE, see below |

Most strings are wrapped as `{"Value": "..."}`; `cvrf.text()` unwraps them.

## Vulnerability

| Key | Content |
| --- | --- |
| `Title.Value`, `CVE`, `Ordinal` | |
| `CWE[]` | `ID`, `Value` |
| `Notes[]` | `Title`, `Type`, `Ordinal`, `Value` (HTML). Description = type 2, FAQ = 4, component tag = 7, CNA = 8, "Customer Action Required" = 6 |
| `ProductStatuses[]` | `Type` (3 = Known Affected), `ProductID[]` |
| `Threats[]` | `Type` 0 Impact / 1 Exploit Status / 3 Severity, `Description.Value`, `ProductID[]` (one per product for 0 and 3; a single row for 1) |
| `CVSSScoreSets[]` | `BaseScore`, `TemporalScore`, `EnvironmentalScore`, `Vector`, `ProductID[]` |
| `Remediations[]` | see below |
| `Acknowledgments[]` | `Name[].Value`, `URL[]` |
| `RevisionHistory[]` | `Number`, `Date`, `Description.Value` |
| `DiscoveryDate`, `ReleaseDate` + `*Specified` | unused by MSRC (`0001-01-01`, `false`) |

Exploit status is a single string: `Publicly Disclosed:No;Exploited:Yes;Latest Software
Release:Exploitation Detected`. Open-source / Mariner CVEs often have no exploit-status
threat row at all.

### Remediation

| Key | Content |
| --- | --- |
| `Type` | 2 Vendor Fix (the update), 3 Release Notes (link to the KB page), 6 Known Issue, 0 Workaround, 1 Mitigation |
| `Description.Value` | KB number (digits only) for Windows/Office/.NET; for Mariner e.g. `CBL-Mariner Releases` |
| `URL` | Vendor Fix: `https://catalog.update.microsoft.com/v7/site/Search.aspx?q=KB5068861` (or a download-center / release-notes page). Release Notes: `https://support.microsoft.com/help/5068861` |
| `SubType` | Vendor Fix: `Security Update`, `Security Hotpatch Update`, `Monthly Rollup`, `Security Only`, `IE Cumulative`... Release Notes: the KB number again |
| `Supercedence` | KB this one replaces (spelled this way in the data) |
| `RestartRequired.Value` | `Yes`, `No`, `Maybe` |
| `FixedBuild` | e.g. `10.0.26100.7171`, `16.0.5526.1002`, `1.6.26-13` |
| `ProductID[]` | products this remediation applies to |
| `AffectedFiles[]` | always empty in the observed data |

## Integer enumerations

The XML form carries these as attribute strings; the JSON form uses integers. Verified by
aligning the two serialisations of `2025-Nov` on 2026-12-12 (`reference/` test in
`tests/test_cvrf.py` covers the labels the client emits).

| Enumeration | Verified values | Unverified (CVRF 1.1 order) |
| --- | --- | --- |
| Note `Type` | 1 Details, 2 Description, 4 FAQ, 5 Legal Disclaimer, 6 Other, 7 Tag, 8 CNA | 0 General, 3 Summary |
| Threat `Type` | 0 Impact, 1 Exploit Status, 3 Severity | 2 Target Set |
| Remediation `Type` | 0 Workaround, 2 Vendor Fix, 3 Release Notes, 6 Known Issue | 1 Mitigation, 4 None Available, 5 Will Not Fix |
| ProductStatus `Type` | 3 Known Affected | others never observed |
| DocumentTracking `Status` | 2 Final | 0 Draft, 1 Interim |
| Branch `Type` | 0 Vendor, 1 Product Family | 2+ per CVRF spec |

## Product IDs

Windows/Office products have numeric IDs (`11923` = Windows Server 2022). Mariner /
Azure Linux rows use compound IDs such as `20657-17086`. The same ID is stable across
monthly documents. Product families come from the `Branch` tree: Windows, ESU, Microsoft
Office, SQL Server, Developer Tools, Browser, Azure, Mariner, Open Source Software,
System Center, Microsoft Dynamics, Other.

## How the client derives answers

- **CVE -> document**: `/updates('CVE-...')`, then `find_cve` inside that document.
- **KB -> CVEs/products**: `kb_index()` groups Vendor Fix remediations by KB; the KB can
  appear in several monthly documents when it is re-released, so `msrc kb` scans the
  documents you select (default: the 3 most recent).
- **Product -> CVEs/KBs**: regex over `FullProductName` and family names, then
  `ProductStatuses` membership.
- **Severity per product**: `Threats` with `Type` 3 keyed by `ProductID`; `max_severity`
  is the highest across products.
