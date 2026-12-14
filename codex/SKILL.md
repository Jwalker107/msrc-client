---
name: msrc-client
description: Look up Microsoft CVEs, KBs, Patch Tuesday releases, affected builds, and Microsoft Update Catalog packages.
---

Use the bundled MSRC tools. Choose one call using the user's narrowest known
filters and pass the advisory document when known.

- Fix or package metadata for a CVE or KB: `msrc_find_fix`. Pass product and architecture when known.
- Advisory or affected builds: `msrc_vulnerability`. For a KB, use `msrc_kb`.
- Recent releases or CVEs by product or severity: `msrc_search`. Set a small limit.
- Verify a Microsoft update download: `msrc_verify_url`.

Use default compact results. Request full detail or package hashing only when
needed. Report the document ID, KB, or catalog update ID when returned. If a
lookup fails, report the error and any unresolved fields.
