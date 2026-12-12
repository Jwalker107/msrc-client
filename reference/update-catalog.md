# Microsoft Update Catalog scraping contract

MSRC tells you *which* KB fixes a CVE; it does not host packages. The Vendor Fix URL in
CVRF points at <https://catalog.update.microsoft.com/v7/site/Search.aspx?q=KB5068861>,
a web page. The catalog has no documented API, so `msrc_client.catalog` scrapes three
pages. Everything below was observed on 2026-12-12; the HTML is ASP.NET Web Forms and
may change, in which case the regular expressions in `catalog.py` are the place to fix
and `tests/fixtures/catalog-*.html` are the pages to refresh.

The catalog returns an error page to clients it does not recognise as a browser; all
requests send a Chrome-like `User-Agent`.

## 1. Search

`GET https://www.catalog.update.microsoft.com/Search.aspx?q={query}&p={page}`

- 25 rows per page; `p` is zero-based. The page shows `1 - 25 of 116 (page 1 of 5)` in
  `ctl00_catalogBody_searchDuration`, which the parser reads for paging. A page past the
  end returns 200 with no rows. No results: `ctl00_catalogBody_noResults`.
- The ASP.NET `__doPostBack` "next page" link does **not** work from a script (302 to
  `Error.aspx`); the `p` query parameter does.
- Each row: `<tr id="{updateId}_R{n}">` with cells title, products, classification,
  last updated, version, size (`<span id="{id}_size">3912.1 MB</span>` plus hidden
  `<span id="{id}_originalSize">4102111474</span>` in bytes, the sum of all files).
- Query tips: `KB5068861` matches every package carrying that KB (all architectures and
  SKUs). Free text works (`Cumulative Update for Windows 11 Version 24H2 x64`). The catalog
  ignores punctuation; quote nothing.

## 2. Details

`GET https://www.catalog.update.microsoft.com/ScopedViewInline.aspx?updateid={updateId}`

Labelled fields the parser extracts: title, last modified, size, description,
architecture, classification, supported products, supported languages, MSRC number,
MSRC severity, KB article numbers, more information / support URL, restart behavior,
may request user input, must be installed exclusively, requires network connectivity,
uninstall notes/steps, "replaced by" list (`supersededbyInfo`) and "replaces" list
(`supersedesInfo`).

## 3. Download files

`POST https://www.catalog.update.microsoft.com/DownloadDialog.aspx`
with form field `updateIDs=[{"size":0,"languages":"","uidInfo":"{id}","updateID":"{id}"}]`
(the other fields the page sends may be empty). The response is HTML with a script:

```js
downloadInformation[0].updateID ='16261f61-...';
downloadInformation[0].enTitle ='2025-11 Cumulative Update for Windows 11 Version 24H2 ... (KB5068861) (26100.7171)';
downloadInformation[0].files[0].url = 'https://catalog.sf.dl.delivery.mp.microsoft.com/filestreamingservice/files/.../windows11.0-kb5068861-x64_acc4fe9c...msu';
downloadInformation[0].files[0].digest = 'rMT+nJKINcDUTNwEGdGGfb0rYrI=';      // base64 SHA1
downloadInformation[0].files[0].sha256 = 'wuMX24pCKlLJZraFs7M/z68...';         // base64 SHA256
downloadInformation[0].files[0].fileName = 'windows11.0-kb5068861-x64_acc4fe9c....msu';
```

- `digest` is the SHA1 and `sha256` the SHA256, both base64; the client converts them to
  hex. The 40-hex suffix in the file name is the same SHA1 (`sha1_matches_file_name`).
- One update can ship several files. Windows 11 24H2+ cumulative updates include the
  prerequisite checkpoint/SSU package (a different KB in the file name). The client marks
  the file whose name carries the update's own KB as `is_primary` and lists it first.
- The download hosts (`catalog.sf.dl.delivery.mp.microsoft.com`, `download.windowsupdate.com`,
  `catalog.s.download.windowsupdate.com`) answer `HEAD` with `Content-Length`,
  `Last-Modified` and an `ETag` equal to the base64 SHA1, which `msrc verify` uses as a
  no-download integrity check (`etag_sha1`). They support `Range`, so `--hash` streams the
  file and computes both digests when a full check is required.
- Sizes: the search listing gives the total for all files; per-file sizes come from the
  `HEAD` request (`--verify`).

## Mapping an MSRC remediation to a package

1. `msrc kb KB5068861` (or `msrc vuln CVE-...`): products, `fixed_builds`, `restart_required`.
2. `msrc downloads KB5068861 --arch x64 --title-filter "Windows 11 Version 24H2" --verify`
   (or `msrc kb KB5068861 --downloads ...`): catalog rows filtered to the SKU, each with
   `files[]` (URL, SHA1, SHA256, size, exists) and an `install` block.
3. Confirm `superseded_by` is what you expect (an old KB will list newer cumulative
   updates); for the newest package of a product line search by title instead of KB.

Packages that are **not** in the catalog: Microsoft 365 Apps (Click-to-Run), Edge,
Mariner/Azure Linux, most Azure services, Visual Studio, and some products whose Vendor
Fix URL is a download-center or release-notes page. For those, follow the URL that the
CVRF remediation gives.
