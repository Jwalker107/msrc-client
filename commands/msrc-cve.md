---
description: Summarize one Microsoft CVE from MSRC: severity, impact, CVSS, exploit status, affected product lines and the KBs that fix them.
argument-hint: <CVE-yyyy-nnnnn> [document id] [full]
allowed-tools: Bash(python:*)
---

Summarize this CVE from the tool output below: what it is, how severe, whether exploited or publicly disclosed, and a table of product lines with their KB, fixed build and restart requirement. Everything must come from the output; cite the document_id.

!`python "${CLAUDE_PLUGIN_ROOT}/scripts/msrc-cmd.py" cve $ARGUMENTS`
