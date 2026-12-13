"""Offline tests for the shaped tools, the MCP server and the adapter contracts."""
import inspect
import io
import json
import tomllib
from pathlib import Path

import pytest
from conftest import read_fixture

from msrc_client.api import MsrcApi
from msrc_client.catalog import UpdateCatalog
from msrc_client.mcp_server import McpServer
from msrc_client.tools import (TOOL_SPECS, TOOLS_BY_NAME, MsrcTools, call_tool, collapse_products,
                               mcp_tool_definitions, tool_definitions)
from msrc_client import cli

ROOT = Path(__file__).resolve().parents[1]
SHA1 = "acc4fe9c928835c0d44cdc0419d1867dbd2b62b2"
FILE_URL = "windows11.0-kb5068861-x64_" + SHA1


def _tools(fake_http_factory):
    cvrf = read_fixture("cvrf-2025-Nov.trimmed.json", True)
    doc = json.dumps({"value": [{"ID": "2025-Nov", "InitialReleaseDate": "2025-11-11T08:00:00Z"}]}).encode()
    http = fake_http_factory([
        ("updates('CVE-2025-62215')", 200, {"Content-Type": "application/json"}, doc),
        ("updates('2025-Nov')", 200, {"Content-Type": "application/json"}, doc),
        ("updates", 200, {"Content-Type": "application/json"}, read_fixture("updates.json", True)),
        ("cvrf/2025-Nov", 200, {"Content-Type": "application/json"}, cvrf),
        ("Search.aspx", 200, {"Content-Type": "text/html"}, read_fixture("catalog-search-KB5068861.html", True)),
        ("DownloadDialog.aspx", 200, {"Content-Type": "text/html"}, read_fixture("catalog-downloaddialog-16261f61.html", True)),
        ("ScopedViewInline.aspx", 200, {"Content-Type": "text/html"}, read_fixture("catalog-details-16261f61.html", True)),
        (FILE_URL, 200, {"Content-Length": "12345", "ETag": '"rMT+nJKINcDUTNwEGdGGfb0rYrI="'}, b""),
        ("delivery.mp.microsoft.com", 200, {"Content-Length": "1"}, b""),
    ])
    return http, MsrcTools(MsrcApi(http), UpdateCatalog(http), http)


def test_collapse_products():
    out = collapse_products([
        "Windows 11 Version 24H2 for x64-based Systems", "Windows 11 Version 24H2 for ARM64-based Systems",
        "Windows Server 2022", "Windows Server 2022 (Server Core installation)",
        "Windows Server 2025 (Server Core installation)", "Windows 10 Version 1607 for 32-bit Systems",
    ])
    assert out == ["Windows 10 Version 1607 (x86)", "Windows 11 Version 24H2 (ARM64, x64)",
                   "Windows Server 2022 (incl. Server Core)", "Windows Server 2025 (Server Core)"]


def test_vulnerability_shape(fake_http_factory):
    http, t = _tools(fake_http_factory)
    v = t.vulnerability("CVE-2025-62215")
    assert v["cve"] == "CVE-2025-62215" and v["document_id"] == "2025-Nov" and v["exploited"] == "Yes"
    assert v["product_lines"] and all("products" in pl and "kbs" in pl for pl in v["product_lines"])
    line = next(pl for pl in v["product_lines"] if any(k["kb"] == "5068861" for k in pl["kbs"]))
    assert any(p.startswith("Windows 11 Version 24H2") for p in line["products"])
    assert "faq" not in v and "remediations" not in v
    full = t.vulnerability("CVE-2025-62215", detail="full", document="2025-Nov")
    assert "remediations" in full and "affected_products" in full
    assert sum(1 for c in http.calls if "cvrf/2025-Nov" in c[1]) == 1  # document fetched once, reused


def test_kb_shape(fake_http_factory):
    _, t = _tools(fake_http_factory)
    k = t.kb("KB5068861", document="2025-Nov")
    assert k["found"] and k["kb"] == "5068861" and k["cve_count"] >= 1
    assert k["cves"][0]["cve"] and "products" in k and k["product_count"] >= len(k["products"])
    miss = t.kb("KB1234567", document="2025-Nov")
    assert miss["found"] is False and miss["searched_documents"] == ["2025-Nov"]
    # not in the recent documents: the catalog title date (2025-11 ...) names the document
    assert t._document_from_catalog("5068861") == "2025-Nov"
    via = t.kb("KB5068861", recent=0)
    assert via["found"] and via["resolved_via"] == "catalog title date" and via["document_ids"] == ["2025-Nov"]


def test_search_filters_and_caps(fake_http_factory):
    _, t = _tools(fake_http_factory)
    r = t.search(document="2025-Nov", limit=1)
    assert r["returned"] == 1 and r["matched"] == 3 and r["truncated"] == 2
    assert r["vulnerabilities"][0]["severity"] in ("Critical", "Important")
    assert t.search(document="2025-Nov", exploited=True)["matched"] == 1
    assert t.search(document="2025-Nov", kb="5068861")["matched"] >= 1
    assert t.search(document="2025-Nov", product="Windows 11 Version 24H2")["matched"] >= 1


def test_find_fix_cve_to_package(fake_http_factory):
    http, t = _tools(fake_http_factory)
    r = t.find_fix("CVE-2025-62215", product="Windows 11 Version 24H2", arch="x64")
    assert r["cve"] == "CVE-2025-62215" and r["kbs"][0]["kb"] == "5068861"
    pkg = r["kbs"][0]["packages"][0]
    assert pkg["update_id"] == "16261f61-fa2d-46a4-bc56-7452f02715f5" and pkg["msrc_severity"] == "Critical"
    f = pkg["files"][0]
    assert f["sha1"] == SHA1 and f["exists"] is True and f["etag_matches_sha1"] is True and f["size"] == 12345
    assert f["bigfix_prefetch"].startswith(f"prefetch {f['file_name']} sha1:{SHA1} size:12345 ")
    assert pkg["install"]["command"].startswith("wusa.exe") and "/quiet /norestart" in pkg["install"]["command"]
    r2 = t.find_fix("KB5068861", product="Windows 11 Version 24H2", document="2025-Nov", verify=False)
    assert r2["kb"] == "5068861" and r2["kbs"][0]["packages"][0]["update_id"] == pkg["update_id"]
    assert "exists" not in r2["kbs"][0]["packages"][0]["files"][0]


def test_verify_url_tool(fake_http_factory):
    _, t = _tools(fake_http_factory)
    r = t.verify_url("https://example.invalid/" + FILE_URL + ".msu", expect_sha1=SHA1.upper(), expect_size=12345)
    assert r["exists"] and r["size_matches"] and r["etag_matches_expected_sha1"]


def test_call_tool_validation(fake_http_factory):
    _, t = _tools(fake_http_factory)
    with pytest.raises(ValueError, match="unknown tool"):
        call_tool(t, "nope", {})
    with pytest.raises(ValueError, match="required"):
        call_tool(t, "msrc_kb", {})
    with pytest.raises(ValueError, match="unknown argument"):
        call_tool(t, "msrc_kb", {"kb": "5068861", "bogus": 1})
    assert call_tool(t, "msrc_kb", {"kb": "5068861", "document": "2025-Nov"})["found"]


def test_tool_contract_is_consistent():
    names = [t.name for t in TOOL_SPECS]
    assert names == ["msrc_find_fix", "msrc_vulnerability", "msrc_kb", "msrc_search", "msrc_verify_url"]
    for spec in TOOL_SPECS:
        assert hasattr(MsrcTools, spec.method)
        assert spec.input_schema["type"] == "object" and spec.input_schema["additionalProperties"] is False
        params = inspect.signature(getattr(MsrcTools, spec.method)).parameters
        assert set(spec.input_schema["properties"]) <= set(params) - {"self"}, spec.name
    assert [d["name"] for d in mcp_tool_definitions()] == names
    assert all("inputSchema" in d for d in mcp_tool_definitions())
    assert all(d.get("strict") is True for d in tool_definitions(strict=True))
    try:
        from msrc_client import claude_tools  # only checked when the SDK extra is installed
    except ImportError:
        return
    assert [fn.name for fn in claude_tools.TOOLS] == names


def test_mcp_server_round_trip(fake_http_factory):
    _, t = _tools(fake_http_factory)
    lines = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "msrc_kb", "arguments": {"kb": "KB5068861", "document": "2025-Nov"}}},
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "msrc_kb", "arguments": {}}},
        {"jsonrpc": "2.0", "id": 5, "method": "ping"},
        {"jsonrpc": "2.0", "id": 6, "method": "resources/read"},
    ]
    stdin = io.StringIO("\n".join(json.dumps(l) for l in lines) + "\nnot json\n")
    stdout = io.StringIO()
    McpServer(t).serve(stdin, stdout)
    out = [json.loads(l) for l in stdout.getvalue().splitlines()]
    by_id = {o.get("id"): o for o in out}
    assert by_id[1]["result"]["serverInfo"]["name"] == "msrc" and by_id[1]["result"]["capabilities"]["tools"] == {"listChanged": False}
    assert [x["name"] for x in by_id[2]["result"]["tools"]] == list(TOOLS_BY_NAME)
    assert by_id[3]["result"]["isError"] is False and by_id[3]["result"]["structuredContent"]["found"] is True
    assert json.loads(by_id[3]["result"]["content"][0]["text"])["kb"] == "5068861"
    assert by_id[4]["result"]["isError"] is True and "required" in by_id[4]["result"]["content"][0]["text"]
    assert by_id[5]["result"] == {}
    assert by_id[6]["error"]["code"] == -32601
    assert by_id[None]["error"]["code"] == -32700
    assert len(out) == 7  # the notification produced no response


def test_cli_find_fix_and_tool(fake_http_factory, monkeypatch, capsys):
    http, _ = _tools(fake_http_factory)
    monkeypatch.setattr(cli, "HttpClient", lambda **kw: http)
    assert cli.main(["find-fix", "CVE-2025-62215", "--product", "Windows 11 Version 24H2", "--no-cache"]) == 0
    r = json.loads(capsys.readouterr().out)
    assert r["kbs"][0]["packages"][0]["files"][0]["sha1"] == SHA1
    assert cli.main(["tool", "msrc_search", "--arg", "document=2025-Nov", "--arg", "limit=2", "--no-cache"]) == 0
    assert json.loads(capsys.readouterr().out)["returned"] == 2
    assert cli.main(["tool", "--list", "--no-cache"]) == 0
    assert len(json.loads(capsys.readouterr().out)) == 5


def test_plugin_files_consistent():
    plugin = json.loads((ROOT / ".claude-plugin" / "plugin.json").read_text("utf-8"))
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text("utf-8"))
    assert plugin["name"] == "msrc-client" and plugin["version"] == pyproject["project"]["version"]
    mcp = json.loads((ROOT / ".mcp.json").read_text("utf-8"))
    assert mcp["mcpServers"]["msrc"]["args"] == ["${CLAUDE_PLUGIN_ROOT}/scripts/msrc-mcp.py"]
    assert (ROOT / "scripts" / "msrc-mcp.py").exists()
    # the plugin's skill copy must stay identical to the root SKILL.md
    assert (ROOT / "SKILL.md").read_text("utf-8") == (ROOT / "skills" / "msrc-client" / "SKILL.md").read_text("utf-8")
    for cmd in ("msrc-fix", "msrc-cve", "msrc-kb", "msrc-recent"):
        body = (ROOT / "commands" / f"{cmd}.md").read_text("utf-8")
        assert body.startswith("---\n") and "allowed-tools: Bash(python:*)" in body and "${CLAUDE_PLUGIN_ROOT}" in body
