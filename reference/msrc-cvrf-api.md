# MSRC CVRF v3.0 API reference (as observed)

Source of truth: the API's own OpenAPI document,
<https://api.msrc.microsoft.com/cvrf/v3.0/swagger/v3/swagger.json>
(Swagger UI: <https://api.msrc.microsoft.com/cvrf/v3.0/swagger/index.html>).
A copy downloaded on 2026-12-12 is kept at [swagger.json](swagger.json). Refresh it with
`msrc swagger -o reference/swagger.json` and re-check the notes below when it changes.

The swagger document is generated from the .NET service and its `components.schemas`
section is mostly framework types (`HttpRequest`, `ODataQueryContext`, ...). The part
that matters is `paths`; everything else below was verified by calling the live API on
2026-12-12.

## Base URL and authentication

- Base: `https://api.msrc.microsoft.com/cvrf/v3.0`
- No API key is required for v3.0. The legacy `api-key` header from v2.0 is still accepted
  and ignored (`--api-key` / `MSRC_API_KEY` exist only for compatibility).
- Format negotiation is by `Accept` header: `application/json` (default for this client)
  or `application/xml`. XML is the native CVRF 1.1 schema (`cvrf:cvrfdoc`); JSON is a
  .NET serialisation of the same object model (see [cvrf-json.md](cvrf-json.md)).

## Endpoints

| Path | Purpose | Notes |
| --- | --- | --- |
| `GET /updates` | All security-update summaries (OData entity set `Updates`) | `Updates` and `updates` are both accepted. 221 rows on 2026-12-12 (one per monthly document plus a few out-of-band ones). |
| `GET /updates('{key}')` | Summaries by key | `key` is a document ID (`2025-Nov`), a CVE (`CVE-2025-62215`, returns the document(s) that contain it) or a year (`2025`, returns that year's documents). `/updates/{key}` and `/Updates({key})` work as well. Unknown keys return an empty `value` array. |
| `GET /cvrf/{id}` | One CVRF document | `id` is a document ID. `/cvrf({id})` is an alias. Unknown ID: `404 "Unable to find the specified file."`. Documents are 1-3 MB JSON / 2-4 MB XML. |
| `GET /csaf/{id}` | CSAF documents | `{id}` is a catch-all path into the CSAF distribution: `advisories/2025/msrc_cve-2025-62215.json`, `vex/2026/msrc_cve-2026-97053.json`, `advisories/index.txt`, `advisories/changes.csv`. Anything else: `400 "Invalid ID format"`. See [csaf.md](csaf.md). |
| `GET /$metadata` | OData EDMX | Describes the `Update` entity only. |
| `GET /` | OData service document | Lists the single entity set `Updates`. Ignores `Accept: application/xml` and answers JSON. |

### Update summary shape

```json
{
  "ID": "2025-Nov",
  "Alias": "2025-Nov",
  "DocumentTitle": "November 2025 Security Updates",
  "Severity": null,
  "InitialReleaseDate": "2025-11-11T08:00:00Z",
  "CurrentReleaseDate": "2026-12-08T14:06:03Z",
  "CvrfUrl": "https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/2025-Nov"
}
```

`Severity` was `null` for every row. IDs are normally `yyyy-Mon` but not always
(`2018-FEB`, `Dec-2026` for "December 2026 Early Security Updates"); the client's
`sort_document_ids` handles both spellings. `CurrentReleaseDate` moves whenever any
vulnerability in the document is revised, so very old documents can carry recent dates.

## OData query options on `/updates`

| Option | Result on 2026-12-12 | Client behaviour |
| --- | --- | --- |
| `$filter=InitialReleaseDate ge 2025-10-01T00:00:00Z` | 200, filtered | used for `--since` / `--until` |
| `$filter=CurrentReleaseDate ge ...` | 200, filtered | `--date-field CurrentReleaseDate` |
| `$filter=ID eq '2025-Nov'`, `startswith(...)`, `contains(...)` | 500 Internal server error | filtered client-side |
| `$orderby=CurrentReleaseDate desc` | 200 | passed through with `--orderby` |
| `$skip=215` | 200 | passed through with `--skip` |
| `$top=2` | 500 "An exception was thrown." | `--limit` is applied client-side |
| `$select=ID` | 403 (HTML error page) | not supported |
| `$count=true`, `/Updates/$count` | 400 / 404 | not supported |
| `$search=...` | 400 "Failed validating query options" | not supported |

Date literals must be ISO-8601 with a `Z` suffix and no quotes.

## Rate limits and caching

No rate-limit headers were observed. Responses carry `Cache-Control: no-store`, so the
client keeps its own cache (`--cache-dir`, default `%LOCALAPPDATA%\msrc-client\cache` on
Windows, `~/.cache/msrc-client` elsewhere): 6 h for summaries, 24 h for documents, 1 h
for CSAF listings. `--refresh` re-fetches; `--no-cache` disables it. Retries with
exponential backoff cover 408/429/5xx and transport errors.

## Related, undocumented Microsoft endpoints (not used by this client)

- Security Update Guide OData API: `https://api.msrc.microsoft.com/sug/v2.0/en-US/vulnerability('CVE-...')`,
  `.../affectedProduct?$filter=cveNumber eq 'CVE-...'`. Richer per-product rows (KB, build,
  severity) but no public contract; it backs the Update Guide website.
- Legacy v2.0 CVRF API (`/cvrf/v2.0/...`) required an API key and was retired in favour
  of v3.0 (MSRC blog, July 2024: "Announcing the CVRF API 3.0 upgrade").

## Source material

- Swagger JSON: <https://api.msrc.microsoft.com/cvrf/v3.0/swagger/v3/swagger.json>
- Swagger UI: <https://api.msrc.microsoft.com/cvrf/v3.0/swagger/index.html>
- Microsoft sample code and PowerShell module (`MsrcSecurityUpdates`):
  <https://github.com/microsoft/MSRC-Microsoft-Security-Updates-API>
- Security Update Guide: <https://msrc.microsoft.com/update-guide>
- CVRF 1.1 specification (ICASI, now OASIS CSAF TC): <https://docs.oasis-open.org/csaf/csaf-cvrf/v1.2/csaf-cvrf-v1.2.html>
