---
description: Find the Microsoft update that fixes a CVE or KB, with download URL, size, SHA1/SHA256, install command and BigFix prefetch line.
argument-hint: <CVE-yyyy-nnnnn | KBnnnnnnn> [product words] [x64|arm64|x86]
allowed-tools: Bash(python:*)
---

Report the fix for the request below. Quote the KB, fixed builds, restart requirement, update_id, file name, URL, size, SHA1, SHA256 and install command exactly as the tool printed them; say "not found" rather than guessing. If several KBs or packages came back, list each product line once.

Request: $ARGUMENTS

!`python "${CLAUDE_PLUGIN_ROOT}/scripts/msrc-cmd.py" fix $ARGUMENTS`
