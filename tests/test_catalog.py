from conftest import read_fixture

from msrc_client.catalog import UpdateCatalog, arch_of, b64_to_hex, filter_rows
from msrc_client.install import install_command
from msrc_client.verify import head_check, verify_file_entry


def test_parse_search_page():
    page = UpdateCatalog.parse_search(read_fixture("catalog-search-KB5068861.html"))
    assert page["total"] == 5 and page["pages"] == 1 and not page["no_results"]
    rows = {r["update_id"]: r for r in page["results"]}
    r = rows["16261f61-fa2d-46a4-bc56-7452f02715f5"]
    assert r["title"].startswith("2025-11 Cumulative Update for Windows 11 Version 24H2 for x64-based Systems (KB5068861)")
    assert r["products"] == "Windows 11"
    assert r["classification"] == "Security Updates"
    assert r["last_updated"] == "11/11/2025"
    assert r["size"] == "3912.1 MB"
    assert r["size_bytes"] == 4102111474
    assert r["kb"] == "5068861"
    assert r["architecture"] == "x64"
    assert sum(1 for x in rows.values() if x["architecture"] == "arm64") == 2


def test_parse_no_results():
    page = UpdateCatalog.parse_search(read_fixture("catalog-search-noresults.html"))
    assert page["results"] == [] and page["no_results"] and page["total"] == 0


def test_filter_rows():
    rows = UpdateCatalog.parse_search(read_fixture("catalog-search-KB5068861.html"))["results"]
    assert len(filter_rows(rows, arch="x64")) == 3
    assert len(filter_rows(rows, arch="arm64", product="Windows 11")) == 2
    assert len(filter_rows(rows, title="24H2", arch="x64", product="^Windows 11$")) == 1
    assert filter_rows(rows, classification="Drivers") == []


def test_parse_download_dialog():
    files = UpdateCatalog.parse_download_dialog(read_fixture("catalog-downloaddialog-16261f61.html"))
    assert len(files) == 2
    primary = files[0]
    assert primary["is_primary"] is True
    assert primary["file_name"] == "windows11.0-kb5068861-x64_acc4fe9c928835c0d44cdc0419d1867dbd2b62b2.msu"
    assert primary["sha1"] == "acc4fe9c928835c0d44cdc0419d1867dbd2b62b2"
    assert primary["sha256"] == "c2e317db8a422a52c966b685b3b33fcfaf11867b6913ebb8a757c817644690eb"
    assert primary["sha1_matches_file_name"] is True
    assert primary["url"].startswith("https://catalog.sf.dl.delivery.mp.microsoft.com/")
    assert files[1]["is_primary"] is False and "kb5043080" in files[1]["file_name"]


def test_parse_details():
    d = UpdateCatalog.parse_details(read_fixture("catalog-details-16261f61.html"))
    assert d["update_id"] == "16261f61-fa2d-46a4-bc56-7452f02715f5"
    assert d["kb_articles"] == ["5068861"]
    assert d["msrc_severity"] == "Critical"
    assert d["classification"] == "Security Updates"
    assert d["supported_products"] == "Windows 11"
    assert d["support_url"] == "https://support.microsoft.com/help/5068861"
    assert d["restart_behavior"] == "Can request restart"
    assert d["requires_network_connectivity"] == "No"
    assert len(d["superseded_by"]) > 10
    assert any("KB5043080" in s for s in d["supersedes"])


def test_helpers():
    assert b64_to_hex("rMT+nJKINcDUTNwEGdGGfb0rYrI=") == "acc4fe9c928835c0d44cdc0419d1867dbd2b62b2"
    assert b64_to_hex("not base64!") is None
    assert arch_of("Update for Windows 11 for arm64-based Systems") == "arm64"
    assert arch_of("Security Update for Excel 2016 (KB5002811) 32-Bit Edition") == "x86"
    assert arch_of("Something") == ""


def test_catalog_flow_with_fake_http(fake_http_factory):
    http = fake_http_factory([
        ("Search.aspx", 200, {"Content-Type": "text/html"}, read_fixture("catalog-search-KB5068861.html", True)),
        ("DownloadDialog.aspx", 200, {"Content-Type": "text/html"}, read_fixture("catalog-downloaddialog-16261f61.html", True)),
        ("ScopedViewInline.aspx", 200, {"Content-Type": "text/html"}, read_fixture("catalog-details-16261f61.html", True)),
    ])
    cat = UpdateCatalog(http)
    entries = cat.resolve("KB5068861", arch="x64", title="Windows 11 Version 24H2", max_results=5)
    assert len(entries) == 1
    e = entries[0]
    assert e["files"][0]["sha1"] == "acc4fe9c928835c0d44cdc0419d1867dbd2b62b2"
    assert e["msrc_severity"] == "Critical"
    post = [c for c in http.calls if c[0] == "POST"][0]
    assert "16261f61-fa2d-46a4-bc56-7452f02715f5" in post[2]["updateIDs"]


def test_head_check_and_verify(fake_http_factory):
    url = "https://example.invalid/files/windows11.0-kb5068861-x64_acc4fe9c928835c0d44cdc0419d1867dbd2b62b2.msu"
    http = fake_http_factory([
        (url, 200, {"Content-Length": "12345", "ETag": '"rMT+nJKINcDUTNwEGdGGfb0rYrI="', "Last-Modified": "Tue, 11 Nov 2025 01:29:12 GMT"}, b""),
        ("missing", 404, {}, b""),
    ])
    r = head_check(http, url)
    assert r["exists"] and r["size"] == 12345 and r["etag_sha1"] == "acc4fe9c928835c0d44cdc0419d1867dbd2b62b2"
    v = verify_file_entry(http, {"url": url, "sha1": "acc4fe9c928835c0d44cdc0419d1867dbd2b62b2", "sha256": None, "file_name": "x.msu"})
    assert v["exists"] and v["etag_matches_sha1"] is True and v["size"] == 12345
    miss = head_check(http, "https://example.invalid/missing.msu")
    assert miss["exists"] is False and miss["status"] == 404


def test_install_commands():
    msu = install_command("windows11.0-kb5068861-x64_abc.msu")
    assert msu["command"] == 'wusa.exe "windows11.0-kb5068861-x64_abc.msu" /quiet /norestart'
    assert msu["alternatives"][0].startswith("dism.exe /Online /Add-Package")
    assert "3010" in msu["exit_codes"]
    assert install_command("x.cab")["command"].startswith("dism.exe /Online /Add-Package /PackagePath:")
    assert install_command("x.msp")["command"].startswith("msiexec.exe /p")
    sql = install_command("sqlserver2022-kb5058721-x64.exe", "Security Update for SQL Server 2022 RTM GDR (KB5058721)")
    assert "/IAcceptSQLServerLicenseTerms" in sql["command"]
    office = install_command("excel2016-kb5002811-fullfile-x64-glb.exe", "Security Update for Microsoft Excel 2016 (KB5002811) 64-Bit Edition")
    assert office["command"].endswith("/quiet /norestart")
    assert install_command("x.msu", allow_restart=True)["command"] == 'wusa.exe "x.msu" /quiet'
    assert install_command("x.zip")["command"] == ""
