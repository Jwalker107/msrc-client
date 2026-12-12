import json
from datetime import datetime, timezone

from conftest import read_fixture

from msrc_client.api import MsrcApi, classify_key, parse_user_date, sort_document_ids
from msrc_client.output import render, to_table, to_xml
from msrc_client import cli


def _api(fake_http_factory, extra_routes=()):
    updates = read_fixture("updates.json", True)
    cvrf = read_fixture("cvrf-2025-Nov.trimmed.json", True)
    one = json.dumps({"@odata.context": "x", "value": [json.loads(updates)["value"][-1]]}).encode()
    routes = list(extra_routes) + [
        ("updates('CVE-2025-62215')", 200, {"Content-Type": "application/json"},
         json.dumps({"value": [{"ID": "2025-Nov", "InitialReleaseDate": "2025-11-11T08:00:00Z"}]}).encode()),
        ("updates('2025-Nov')", 200, {"Content-Type": "application/json"},
         json.dumps({"value": [{"ID": "2025-Nov", "InitialReleaseDate": "2025-11-11T08:00:00Z"}]}).encode()),
        ("updates('2025')", 200, {"Content-Type": "application/json"},
         json.dumps({"value": [{"ID": "2025-Nov", "InitialReleaseDate": "2025-11-11T08:00:00Z"},
                               {"ID": "2025-Dec", "InitialReleaseDate": "2025-12-09T08:00:00Z"}]}).encode()),
        ("updates", 200, {"Content-Type": "application/json"}, updates),
        ("cvrf/2025-Nov", 200, {"Content-Type": "application/json"}, cvrf),
        ("csaf/advisories/2025/msrc_cve-2025-62215.json", 200, {"Content-Type": "application/json"}, b'{"document": {"title": "t"}}'),
        ("advisories/index.txt", 200, {"Content-Type": "text/plain"}, b"2024/msrc_cve-2024-1.json\n2025/msrc_cve-2025-62215.json\n"),
        ("advisories/changes.csv", 200, {"Content-Type": "text/csv"}, b'"2025/msrc_cve-2025-62215.json","2025-11-11T08:00:00Z"\n'),
    ]
    http = fake_http_factory(routes)
    return http, MsrcApi(http)


def test_classify_and_sort():
    assert classify_key("CVE-2025-62215") == "cve"
    assert classify_key("2025") == "year"
    assert classify_key("2025-Nov") == "document"
    assert classify_key("Dec-2026") == "document"
    assert classify_key("hello") == "unknown"
    ordered = sort_document_ids(["2025-Nov", "2018-FEB", "Dec-2026", "2026-Dec"])
    assert set(ordered[:2]) == {"2026-Dec", "Dec-2026"} and ordered[2:] == ["2025-Nov", "2018-FEB"]


def test_parse_user_date():
    assert parse_user_date("2025-11-01") == datetime(2025, 11, 1, tzinfo=timezone.utc)
    assert parse_user_date("2025-11-01T10:00:00Z") == datetime(2025, 11, 1, 10, tzinfo=timezone.utc)
    assert (datetime.now(timezone.utc) - parse_user_date("30d")).days in (29, 30)


def test_list_updates_filters_and_sorts(fake_http_factory):
    http, api = _api(fake_http_factory)
    rows = api.list_updates(since=parse_user_date("2026-11-01"))
    assert rows and rows[0]["ID"] == "2026-Dec"
    url = http.calls[-1][1]
    assert "%24filter=InitialReleaseDate%20ge%202026-11-01T00%3A00%3A00Z" in url
    assert api.resolve_document_ids("CVE-2025-62215") == ["2025-Nov"]
    assert api.resolve_document_ids("2025") == ["2025-Dec", "2025-Nov"]
    assert api.recent_document_ids(2) == ["2026-Dec", "Dec-2026"]


def test_csaf_helpers(fake_http_factory):
    http, api = _api(fake_http_factory)
    assert api.csaf_path("CVE-2025-62215") == "advisories/2025/msrc_cve-2025-62215.json"
    assert api.csaf_document("CVE-2025-62215")["document"]["title"] == "t"
    assert api.csaf_index()[-1] == "2025/msrc_cve-2025-62215.json"
    assert api.csaf_changes()[0]["changed"] == "2025-11-11T08:00:00Z"


def test_render_formats():
    obj = {"a": 1, "list": [{"x": "y", "n": None, "b": True}]}
    assert json.loads(render(obj, "json"))["a"] == 1
    xml = to_xml(obj, "root")
    assert "<list>" in xml and "<n/>" in xml and "<b>true</b>" in xml and "<x>y</x>" in xml
    table = to_table([{"col": "v" * 100, "k": 1}])
    assert "..." in table and table.splitlines()[0].startswith("col")
    assert render("raw", "json", raw_text="<x/>") == "<x/>\n"


def test_cli_vuln_offline(fake_http_factory, monkeypatch, capsys):
    http, api = _api(fake_http_factory)

    class Ctx(cli.Context):
        def __init__(self, args):
            self.args = args
            self.http = http
            self.api = api
            self.catalog = None
            self._docs = {}

    monkeypatch.setattr(cli, "Context", Ctx)
    assert cli.main(["--no-cache", "vuln", "CVE-2025-62215", "--no-faq", "-f", "json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["cve"] == "CVE-2025-62215" and out["severity"] == "Important"
    assert out["update_summaries"][0]["ID"] == "2025-Nov"

    assert cli.main(["--no-cache", "kb", "5068861", "--id", "2025-Nov", "-f", "table"]) == 0
    text = capsys.readouterr().out
    assert "CVE-2025-60724" in text and "5066835" in text  # supersedence

    assert cli.main(["--no-cache", "vulns", "--id", "2025-Nov", "--exploited", "-f", "table"]) == 0
    text = capsys.readouterr().out
    assert "CVE-2025-62215" in text and "CVE-2025-60724" not in text

    assert cli.main(["--no-cache", "product", "Windows Server 2022$", "--id", "2025-Nov"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["products"][0]["product_id"] == "11923"
    assert any(k["kb"] == "5068787" for k in out["kbs"])

    assert cli.main(["--no-cache", "-f", "table", "updates", "--limit", "2"]) == 0
    assert "2026-Dec" in capsys.readouterr().out


def test_cli_parser_accepts_global_options_after_command():
    p = cli.build_parser()
    a = p.parse_args(["updates", "-f", "table", "--limit", "3"])
    assert a.format == "table" and a.limit == 3
    a = p.parse_args(["-f", "xml", "catalog", "search", "KB1", "--all"])
    assert a.format == "xml" and a.all is True
    a = p.parse_args(["downloads", "KB5068861", "--arch", "x64", "--verify", "--prefetch"])
    assert a.arch == "x64" and a.verify and a.prefetch
