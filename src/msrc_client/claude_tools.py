"""Claude API adapter: the five MSRC tools as ``@beta_tool`` functions for the SDK Tool Runner.

Install the extra first: ``pip install "msrc-client[claude]"`` (adds the ``anthropic`` SDK).
Credentials: ``ant auth login`` (Claude Console sign-in) or ``ANTHROPIC_API_KEY``.

    from msrc_client.claude_tools import TOOLS, ask
    print(ask("What fixes CVE-2025-62215 on Windows 11 24H2 x64? Give me the URL and SHA256."))

Or add ``TOOLS`` to your own ``client.beta.messages.tool_runner(...)`` call. The
functions return JSON text (the runner sends tool results as text); the dicts come from
``msrc_client.tools`` so results are identical to the MCP server's.
"""
from __future__ import annotations

import json
from typing import Any, Optional

try:
    import anthropic
    from anthropic import beta_tool
except ImportError as exc:  # pragma: no cover - exercised only without the extra
    raise ImportError("msrc_client.claude_tools needs the 'anthropic' SDK: pip install \"msrc-client[claude]\"") from exc

from .tools import MsrcTools, to_text

DEFAULT_MODEL = "claude-opus-5-5"
SYSTEM_PROMPT = (
    "You answer questions about Microsoft security updates using the msrc_* tools. Every KB, build, URL, hash and "
    "severity you state must come from a tool result in this conversation; say which tool and document_id it came from. "
    "Prefer msrc_find_fix when the user wants the update package; msrc_search for lists; msrc_vulnerability or msrc_kb "
    "for one item. If a tool reports an error or no result, say so instead of guessing."
)

_tools: Optional[MsrcTools] = None


def configure(tools: Optional[MsrcTools] = None, **kw: Any) -> MsrcTools:
    """Set the shared MsrcTools instance (cache_dir=, no_cache=, timeout=, retries=)."""
    global _tools
    _tools = tools or MsrcTools.default(**kw)
    return _tools


def _t() -> MsrcTools:
    return _tools or configure()


@beta_tool
def msrc_find_fix(cve_or_kb: str, product: str = "", arch: str = "x64", verify: bool = True,
                  document: str = "", max_packages: int = 5, max_kbs: int = 3, include_prefetch: bool = True) -> str:
    """One call from a Microsoft CVE or KB to the deployable fix: KB(s), fixed builds, restart requirement, supersedence, and the Update Catalog package(s) with direct download URL, size, SHA1, SHA256, existence check, newest superseding update, silent install command and BigFix prefetch line. Prefer it over chaining other tools.

    Args:
        cve_or_kb: CVE id (CVE-2025-62215) or KB number (KB5068861 / 5068861).
        product: Regex on the MSRC product name to pick the product line, e.g. "Windows 11 Version 24H2" or "Windows Server 2022".
        arch: x64 (default), arm64, x86, or empty for all architectures.
        verify: HEAD each file for existence, size and ETag/SHA1 agreement.
        document: MSRC document id (2025-Nov) or year to search instead of auto-resolving.
        max_packages: Catalog packages per KB.
        max_kbs: KBs to resolve when a CVE spans many product lines.
        include_prefetch: Emit a BigFix ActionScript prefetch line per file.
    """
    return to_text(_t().find_fix(cve_or_kb, product=product or None, arch=arch or None, verify=verify,
                                 document=document or None, max_packages=max_packages, max_kbs=max_kbs,
                                 include_prefetch=include_prefetch))


@beta_tool
def msrc_vulnerability(cve: str, detail: str = "summary", document: str = "") -> str:
    """Everything MSRC publishes about one CVE, compacted: title, severity, impact, CVSS, exploit status, CWE, description, and product lines grouped by the KB that fixes them with fixed builds, restart and supersedence.

    Args:
        cve: CVE id, e.g. CVE-2025-62215.
        detail: "summary" (default) or "full" (adds FAQ, raw remediations, all product ids, acknowledgments, revision history).
        document: MSRC document id to read instead of auto-resolving.
    """
    return to_text(_t().vulnerability(cve, detail=detail, document=document or None))


@beta_tool
def msrc_kb(kb: str, document: str = "", recent: int = 3, cve_limit: int = 10, detail: str = "summary") -> str:
    """What a Microsoft KB fixes: CVEs sorted by severity, products, update type, fixed builds, restart requirement, superseded KB, catalog and support URLs.

    Args:
        kb: KB number, KB5068861 or 5068861.
        document: MSRC document id (2025-Nov) or year (2025) to search; default scans recent documents.
        recent: How many recent monthly documents to scan when document is not given.
        cve_limit: CVE rows to return.
        detail: "summary" (default) or "full".
    """
    return to_text(_t().kb(kb, document=document or None, recent=recent, cve_limit=cve_limit, detail=detail))


@beta_tool
def msrc_search(document: str = "", since: str = "", severity: str = "", exploited: bool = False,
                publicly_disclosed: bool = False, product: str = "", impact: str = "", kb: str = "",
                min_score: float = 0.0, title: str = "", limit: int = 25) -> str:
    """List and filter Microsoft security vulnerabilities: one compact row per CVE sorted by severity then CVSS. Use for "what was released", "what is exploited this month", "which CVEs affect X".

    Args:
        document: MSRC document id (2026-Dec), CVE, or year; default the newest document.
        since: YYYY-MM-DD or relative (30d, 6m): all documents released since then.
        severity: Critical, Important, Moderate or Low.
        exploited: Only CVEs with Exploited:Yes.
        publicly_disclosed: Only CVEs with Publicly Disclosed:Yes.
        product: Regex on product name or family, e.g. "Windows Server 2025".
        impact: Regex on impact, e.g. "Remote Code Execution".
        kb: Only CVEs fixed by this KB.
        min_score: Minimum CVSS base score (0 = no minimum).
        title: Regex on the CVE title.
        limit: Maximum rows.
    """
    return to_text(_t().search(document=document or None, since=since or None, severity=severity or None,
                               exploited=exploited, publicly_disclosed=publicly_disclosed, product=product or None,
                               impact=impact or None, kb=kb or None, min_score=min_score or None,
                               title=title or None, limit=limit))


@beta_tool
def msrc_verify_url(url: str, expect_sha1: str = "", expect_sha256: str = "", expect_size: int = 0,
                    compute_hashes: bool = False) -> str:
    """Check that a download URL exists (HTTP HEAD): status, size, last-modified, and on Microsoft download hosts the ETag decoded as SHA1 for comparison without downloading. compute_hashes streams the file and computes SHA1/SHA256 (slow for large packages).

    Args:
        url: The download URL.
        expect_sha1: Expected SHA1 hex.
        expect_sha256: Expected SHA256 hex.
        expect_size: Expected size in bytes (0 = not checked).
        compute_hashes: Download and hash the content.
    """
    return to_text(_t().verify_url(url, expect_sha1=expect_sha1 or None, expect_sha256=expect_sha256 or None,
                                   expect_size=expect_size or None, compute_hashes=compute_hashes))


TOOLS = [msrc_find_fix, msrc_vulnerability, msrc_kb, msrc_search, msrc_verify_url]


def ask(question: str, *, model: str = DEFAULT_MODEL, effort: str = "high", client: Optional["anthropic.Anthropic"] = None,
        max_tokens: int = 16000) -> str:
    """Run one question through the Tool Runner and return Claude's final text.

    Adaptive thinking is the default on this model, so no ``thinking`` parameter is sent.
    """
    client = client or anthropic.Anthropic()
    runner = client.beta.messages.tool_runner(
        model=model,
        max_tokens=max_tokens,
        system=SYSTEM_PROMPT,
        output_config={"effort": effort},
        tools=TOOLS,
        messages=[{"role": "user", "content": question}],
    )
    final = runner.until_done()
    if final.stop_reason == "refusal":
        details = getattr(final, "stop_details", None)
        return f"(refused: {getattr(details, 'category', None)} {getattr(details, 'explanation', '')})".strip()
    return "\n".join(block.text for block in final.content if block.type == "text")


if __name__ == "__main__":  # python -m msrc_client.claude_tools "question"
    import sys
    print(ask(" ".join(sys.argv[1:]) or "What was released by MSRC this month that is exploited in the wild?"))
