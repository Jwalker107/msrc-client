# Worked sessions

Output captured on 2026-12-12 and trimmed. Values will differ as Microsoft revises
documents; re-run the commands rather than copying numbers from here.

## 1. What came out recently?

```text
$ python msrc.py updates --limit 3 -f table
ID        DocumentTitle                         InitialReleaseDate    CurrentReleaseDate    CvrfUrl
--------  ------------------------------------  --------------------  --------------------  ------------------------------------------------------
2026-Dec  December 2026 Security Updates        2026-12-08T08:00:00Z  2026-12-12T08:00:00Z  https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/2026-Dec
Dec-2026  December 2026 Early Security Updates  2026-12-03T08:00:00Z  2026-12-08T08:00:00Z  https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/Dec-2026
2026-Nov  November 2026 Security Updates        2026-11-10T08:00:00Z  2026-12-12T01:02:59Z  https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/2026-Nov

$ python msrc.py cvrf 2025-Nov --summary -f table
id                    2025-Nov
title                 November 2025 Security Updates
status                Final
initial_release_date  2025-11-11T08:00:00
vulnerabilities       200
exploited             1
severity_counts:      Important 102, Moderate 63, Low 12, Critical 17, Unrated 6
families              Azure, Browser, Developer Tools, ESU, Mariner, Microsoft Office, ...
kbs                   5002800, 5002801, ..., 5068861, 5068966, ...

$ python msrc.py vulns --id 2026-Dec --exploited -f table
document_id  cve              severity  impact                  base_score  exploited  publicly_disclosed  kbs                      title
2026-Dec     CVE-2026-105519  Critical  Remote Code Execution   8.1         Yes        Yes                 5143581, 5143582, ...    Microsoft Internet Information Services Remote Code Execu...
2026-Dec     CVE-2026-142748  Critical  Remote Code Execution   9.8         Yes        No                  5138063, 5134786, ...    .NET Framework Remote Code Execution Vulnerability
```

## 2. One CVE, end to end

```text
$ python msrc.py vuln CVE-2025-62215 --no-faq
{
  "document_id": "2025-Nov",
  "cve": "CVE-2025-62215",
  "title": "Windows Kernel Elevation of Privilege Vulnerability",
  "severity": "Important",
  "impacts": ["Elevation of Privilege"],
  "max_base_score": 7.0,
  "exploit_status": {"publicly_disclosed": "No", "exploited": "Yes", "latest_software_release": "Exploitation Detected"},
  "affected_products": [
    {"product_id": "11923", "name": "Windows Server 2022", "family": "Windows", "severity": "Important",
     "base_score": 7.0, "vector": "CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:H/E:F/RL:O/RC:C", "kbs": ["5068787", "5068840"]},
    {"product_id": "12390", "name": "Windows 11 Version 24H2 for x64-based Systems", ..., "kbs": ["5068861", "5068966"]},
    ...
  ],
  "kb_articles": [
    {"kb": "5068791", "subtype": "Security Update",
     "catalog_url": "https://catalog.update.microsoft.com/v7/site/Search.aspx?q=KB5068791",
     "supersedence": "5066586", "restart_required": "Yes", "fixed_builds": ["10.0.17763.8027"],
     "products": ["Windows 10 Version 1809 for 32-bit Systems", "...", "Windows Server 2019"],
     "support_url": "https://support.microsoft.com/help/5068791"},
    ...
  ]
}
```

`5068787` is the Windows Server 2022 Security Update and `5068840` its Security Hotpatch
Update; pick by `subtype`.

## 3. From KB to a package with hashes and an install line

```text
$ python msrc.py kb KB5068861 --id 2025-Nov -f table
kb                5068861
found_in          2025-Nov
subtype           Security Update
supersedence      5066835
restart_required  Yes
fixed_builds      10.0.26100.7171, 10.0.26200.7171
products          Windows 11 Version 24H2 for x64-based Systems, Windows 11 Version 24H2 for ARM64-based Systems,
                  Windows Server 2025, Windows Server 2025 (Server Core installation), Windows 11 Version 25H2 ...
max_severity      Critical
cves:             34 rows (CVE-2025-59505 ... CVE-2025-62215)

$ python msrc.py downloads KB5068861 --arch x64 --title-filter "Windows 11 Version 24H2" --verify --prefetch
{
  "query": "KB5068861",
  "results": 1,
  "updates": [{
    "update_id": "16261f61-fa2d-46a4-bc56-7452f02715f5",
    "title": "2025-11 Cumulative Update for Windows 11 Version 24H2 for x64-based Systems (KB5068861) (26100.7171)",
    "products": "Windows 11", "classification": "Security Updates", "last_updated": "11/11/2025",
    "size": "3912.1 MB", "size_bytes": 4102111474, "kb": "5068861", "architecture": "x64",
    "msrc_severity": "Critical", "restart_behavior": "Can request restart",
    "superseded_by": ["2025-12 Cumulative Update for Windows 11 Version 24H2 for x64-based Systems (KB5072033) (26100.7462)", "..."],
    "files": [
      {
        "file_name": "windows11.0-kb5068861-x64_acc4fe9c928835c0d44cdc0419d1867dbd2b62b2.msu",
        "is_primary": true,
        "url": "https://catalog.sf.dl.delivery.mp.microsoft.com/filestreamingservice/files/5315757b-0dc6-4282-a148-c7bf0b6b0e90/public/windows11.0-kb5068861-x64_acc4fe9c928835c0d44cdc0419d1867dbd2b62b2.msu",
        "sha1": "acc4fe9c928835c0d44cdc0419d1867dbd2b62b2",
        "sha256": "c2e317db8a422a52c966b685b3b33fcfaf11867b6913ebb8a757c817644690eb",
        "exists": true, "http_status": 200, "size": 3568349734,
        "last_modified": "Tue, 11 Nov 2025 01:29:12 GMT", "etag_matches_sha1": true,
        "install": {
          "command": "wusa.exe \"windows11.0-kb5068861-x64_acc4fe9c928835c0d44cdc0419d1867dbd2b62b2.msu\" /quiet /norestart",
          "alternatives": ["dism.exe /Online /Add-Package /PackagePath:\"windows11.0-kb5068861-x64_...msu\" /Quiet /NoRestart"],
          "exit_codes": {"0": "success", "3010": "success, restart required", "...": "..."}
        },
        "bigfix_prefetch": "prefetch windows11.0-kb5068861-x64_acc4fe9c928835c0d44cdc0419d1867dbd2b62b2.msu sha1:acc4fe9c928835c0d44cdc0419d1867dbd2b62b2 size:3568349734 https://catalog.sf.dl.delivery.mp.microsoft.com/filestreamingservice/files/5315757b-0dc6-4282-a148-c7bf0b6b0e90/public/windows11.0-kb5068861-x64_acc4fe9c928835c0d44cdc0419d1867dbd2b62b2.msu sha256:c2e317db8a422a52c966b685b3b33fcfaf11867b6913ebb8a757c817644690eb"
      },
      {
        "file_name": "windows11.0-kb5043080-x64_953449672073f8fb99badb4cc6d5d7849b9c83e8.msu",
        "is_primary": false,
        "sha1": "953449672073f8fb99badb4cc6d5d7849b9c83e8", "size": 533761740, "exists": true, ...
      }
    ]
  }]
}
```

The second file is the checkpoint cumulative update the catalog bundles as a
prerequisite for 24H2; install it first on devices below its build.

## 4. Validate a URL independently

```text
$ python msrc.py verify https://catalog.sf.dl.delivery.mp.microsoft.com/filestreamingservice/files/5315757b-0dc6-4282-a148-c7bf0b6b0e90/public/windows11.0-kb5068861-x64_acc4fe9c928835c0d44cdc0419d1867dbd2b62b2.msu --expect-sha1 acc4fe9c928835c0d44cdc0419d1867dbd2b62b2
{
  "exists": true, "status": 200, "size": 3568349734,
  "last_modified": "Tue, 11 Nov 2025 01:29:12 GMT",
  "etag": "rMT+nJKINcDUTNwEGdGGfb0rYrI=", "etag_sha1": "acc4fe9c928835c0d44cdc0419d1867dbd2b62b2",
  "etag_matches_expected_sha1": true
}
$ python msrc.py verify https://catalog.sf.dl.delivery.mp.microsoft.com/.../nope.msu ; echo $?
{ "exists": false, "status": 404, ... }
2
```

Add `--hash` to download and compute SHA1/SHA256 (slow for multi-GB files; `--save-dir`
keeps the file).

## 5. Office package (different installer type)

```text
$ python msrc.py kb 5002811 --id 2025-Nov --downloads --no-details -f table
products          Microsoft Excel 2016 (32-bit edition), Microsoft Excel 2016 (64-bit edition)
restart_required  Maybe
fixed_builds      16.0.5526.1002
supersedence      5002794
downloads:        Security Update for Microsoft Excel 2016 (KB5002811) 64-Bit Edition / 32-Bit Edition

$ python msrc.py install-command excel2016-kb5002811-fullfile-x64-glb.exe --title "Security Update for Microsoft Excel 2016 (KB5002811) 64-Bit Edition" -f table
command       "excel2016-kb5002811-fullfile-x64-glb.exe" /quiet /norestart
alternatives  "excel2016-kb5002811-fullfile-x64-glb.exe" /passive /norestart, ... /extract:<dir>
```

## 6. CSAF and raw API access

```text
$ python msrc.py csaf CVE-2025-62215 -o CVE-2025-62215.csaf.json
$ python msrc.py csaf-index --changes --since 7d -f table
$ python msrc.py api updates --param '$orderby=CurrentReleaseDate desc' -f table
$ python msrc.py api "updates('2025')" --param '$filter=InitialReleaseDate ge 2025-06-01T00:00:00Z'
$ python msrc.py cvrf 2025-Nov -f xml -o 2025-Nov.cvrf.xml      # native CVRF 1.1 XML, 2.5 MB
$ python msrc.py metadata                                        # OData EDMX
```

## 7. Hand-off to bigfix-skill

Facts the Fixlet author needs, all from the commands above:

| Fixlet element | Source |
| --- | --- |
| Title / description / CVE list / severity | `vuln` or `kb`: `title`, `cves[]`, `max_severity`, `support_url` |
| Applicability relevance | `products` (OS SKU + architecture), `fixed_builds` (build < 10.0.26100.7171) |
| `prefetch` line | `downloads --verify --prefetch` -> `files[].bigfix_prefetch` |
| Action command | `files[].install.command` (`wusa ... /quiet /norestart`) |
| Restart handling | `restart_required` (`Yes`) -> pair the restart marker with `not pending restart` |
| Supersedence note | `supersedence`, catalog `superseded_by` |
