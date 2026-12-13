---
description: List recent Microsoft security vulnerabilities from MSRC, optionally filtered (exploited, severity, product).
argument-hint: [exploited] [Critical|Important] [product regex] [since 30d|YYYY-MM-DD]
allowed-tools: Bash(python:*)
---

Summarize the recent MSRC vulnerabilities in the output below for an operator deciding what to patch first: which document(s), how many matched, the exploited and Critical ones first (CVE, title, severity, KBs), then notable groupings by product. Do not add CVEs that are not in the output.

Requested filters: $ARGUMENTS

!`python "${CLAUDE_PLUGIN_ROOT}/scripts/msrc-cmd.py" recent $ARGUMENTS`
