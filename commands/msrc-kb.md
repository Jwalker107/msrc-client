---
description: Explain a Microsoft KB from MSRC: the CVEs it fixes, products, update type, fixed builds, supersedence and restart requirement.
argument-hint: <KBnnnnnnn> [document id or year]
allowed-tools: Bash(python:*)
---

Explain this KB from the tool output below: update type, products (grouped), fixed builds, what it supersedes, restart behaviour, and the CVEs it fixes sorted by severity (call out any marked exploited). If found is false, say which documents were searched and suggest widening with a year.

!`python "${CLAUDE_PLUGIN_ROOT}/scripts/msrc-cmd.py" kb $ARGUMENTS`
