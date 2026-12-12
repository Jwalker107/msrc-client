# CSAF documents

Microsoft publishes CSAF 2.0 files (OASIS Common Security Advisory Framework) for every
CVE since the November 2024 announcement "Toward greater transparency: publishing
machine-readable CSAF files" (<https://msrc.microsoft.com/blog/2024/11/toward-greater-transparency-publishing-machine-readable-csaf-files/>).

## Where they live

Provider metadata (the CSAF-standard discovery document):
<https://msrc.microsoft.com/csaf/provider-metadata.json>

```text
https://msrc.microsoft.com/csaf/advisories/            csaf_security_advisory documents
https://msrc.microsoft.com/csaf/vex/                   csaf_vex documents
  <dir>/index.txt                                      one path per line: 2025/msrc_cve-2025-62215.json
  <dir>/changes.csv                                    "path","ISO timestamp", newest first
  <dir>/<year>/msrc_cve-<cve>.json                     the document
```

The same tree is exposed through the CVRF API host as
`https://api.msrc.microsoft.com/cvrf/v3.0/csaf/{path}`; the swagger's `/csaf/{id}`
parameter is really that path. Only paths that exist in the tree are accepted; anything
else returns `400 Invalid ID format`.

The directory year is usually the CVE year. Older VEX files are filed under the year
Microsoft published them (e.g. `2000/msrc_cve-1999-0428.json`), so `csaf_document()`
falls back to the index when the obvious path is 404.

## Shape (advisory)

```text
document.title, document.tracking.id ("msrc_CVE-2025-62215"), .status, .version,
         .initial_release_date, .current_release_date, .revision_history[]
document.aggregate_severity.text        "Important"
document.notes[], document.references[], document.acknowledgments[]
product_tree.branches[]                 category product_name -> product_version_range / product_version
                                        product_version product_id matches the CVRF ProductID (11568...)
vulnerabilities[0].cve, .cwe, .title, .notes[], .references[]
vulnerabilities[0].product_status       known_affected (range ids), fixed (CVRF product ids)
vulnerabilities[0].remediations[]       category vendor_fix, url (support.microsoft.com/help/<KB>),
                                        details "10.0.17763.8027:Security Update:https://support.microsoft.com/help/5068791"
vulnerabilities[0].scores[]             cvss_v3 {baseScore, vectorString, ...}, products[]
vulnerabilities[0].threats[]            impact, exploit_status
```

CSAF gives one file per CVE with CVSS components broken out; CVRF gives one file per
month with KB supersedence, restart and `FixedBuild` fields. Use CVRF for patch
engineering and CSAF when a consumer wants the standard format.

## Client commands

```text
msrc csaf CVE-2025-62215                 advisory JSON
msrc csaf CVE-2026-97053 --vex           VEX JSON
msrc csaf --path advisories/index.txt    raw file through the API host
msrc csaf-index --changes --since 7d     recently changed advisories
msrc csaf-index --vex --year 2026        VEX paths for a year
msrc csaf-provider                       provider-metadata.json
```
