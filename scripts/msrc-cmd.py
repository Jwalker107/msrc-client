#!/usr/bin/env python3
"""Turn the free-form words of a slash command into one msrc_* tool call.

    msrc-cmd.py fix    CVE-2025-62215 Windows 11 Version 24H2      -> msrc_find_fix(cve_or_kb, product=...)
    msrc-cmd.py fix    KB5068861 arm64                              -> arch picked up from the words
    msrc-cmd.py cve    CVE-2025-62215 [2025-Nov] [full]             -> msrc_vulnerability
    msrc-cmd.py kb     KB5068861 [2025-Nov | 2025]                  -> msrc_kb
    msrc-cmd.py recent exploited Critical "Windows Server 2025" since 30d  -> msrc_search

Used by commands/*.md (the plugin's slash commands); prints compact JSON. Exit 2 on a
usage error, 3 on an HTTP error, so the agent sees the failure instead of an empty result.
"""
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from msrc_client.http import HttpError  # noqa: E402
from msrc_client.tools import MsrcTools, call_tool, to_text  # noqa: E402

SEVERITIES = {"critical": "Critical", "important": "Important", "moderate": "Moderate", "low": "Low"}
ARCHS = {"x64": "x64", "amd64": "x64", "arm64": "arm64", "x86": "x86", "32-bit": "x86"}
DOC_RE = re.compile(r"^(\d{4}-[A-Za-z]{3}|[A-Za-z]{3}-\d{4}|\d{4})$")


def parse(kind: str, words: list[str]) -> tuple[str, dict]:
    if kind == "fix":
        if not words:
            raise SystemExit("usage: /msrc-fix <CVE|KB> [product regex] [x64|arm64|x86]")
        args = {"cve_or_kb": words[0]}
        rest = []
        for w in words[1:]:
            if w.lower() in ARCHS:
                args["arch"] = ARCHS[w.lower()]
            elif DOC_RE.match(w):
                args["document"] = w
            else:
                rest.append(w)
        if rest:
            args["product"] = " ".join(rest)
        return "msrc_find_fix", args
    if kind == "cve":
        if not words:
            raise SystemExit("usage: /msrc-cve <CVE> [document] [full]")
        args = {"cve": words[0]}
        for w in words[1:]:
            if w.lower() == "full":
                args["detail"] = "full"
            elif DOC_RE.match(w):
                args["document"] = w
        return "msrc_vulnerability", args
    if kind == "kb":
        if not words:
            raise SystemExit("usage: /msrc-kb <KB> [document or year]")
        args = {"kb": words[0]}
        for w in words[1:]:
            if DOC_RE.match(w):
                args["document"] = w
            elif w.lower() == "full":
                args["detail"] = "full"
        return "msrc_kb", args
    if kind == "recent":
        args: dict = {"limit": 40}
        rest = []
        it = iter(words)
        for w in it:
            lw = w.lower()
            if lw in ("exploited", "itw"):
                args["exploited"] = True
            elif lw in ("disclosed", "public"):
                args["publicly_disclosed"] = True
            elif lw in SEVERITIES:
                args["severity"] = SEVERITIES[lw]
            elif lw == "since":
                args["since"] = next(it, None)
            elif DOC_RE.match(w) or re.fullmatch(r"CVE-\d{4}-\d+", w, re.I):
                args["document"] = w
            elif lw.startswith("limit="):
                args["limit"] = int(lw.split("=", 1)[1])
            else:
                rest.append(w)
        if rest:
            args["product"] = " ".join(rest)
        return "msrc_search", {k: v for k, v in args.items() if v is not None}
    raise SystemExit(f"unknown command kind {kind!r}; expected fix, cve, kb or recent")


def main(argv: list[str]) -> int:
    if not argv:
        print(__doc__)
        return 2
    try:
        name, args = parse(argv[0], argv[1:])
        result = call_tool(MsrcTools.default(), name, args)
    except SystemExit as exc:
        print(to_text({"error": str(exc)}))
        return 2
    except ValueError as exc:
        print(to_text({"error": str(exc), "tool": argv[0]}))
        return 2
    except HttpError as exc:
        print(to_text({"error": f"HTTP failure: {exc}", "tool": argv[0]}))
        return 3
    print(to_text({"tool": name, "arguments": args, **result}))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
