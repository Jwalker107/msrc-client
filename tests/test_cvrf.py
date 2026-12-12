from msrc_client.cvrf import CvrfDocument, normalize_kb, strip_html


def test_document_summary(cvrf_json):
    doc = CvrfDocument(cvrf_json)
    s = doc.summary()
    assert doc.id == "2025-Nov"
    assert s["status"] == "Final"
    assert s["vulnerabilities"] == 3
    assert s["exploited"] == 1
    assert "5068861" in s["kbs"]
    assert "Windows" in s["families"]


def test_product_tree(cvrf_json):
    doc = CvrfDocument(cvrf_json)
    assert doc.product_name("11923") == "Windows Server 2022"
    assert doc.product_family("11923") == "Windows"
    assert doc.product_name("nope").startswith("(unknown")
    prods = doc.find_products(r"Windows 11 Version 24H2 for x64")
    assert len(prods) == 1 and prods[0].name == "Windows 11 Version 24H2 for x64-based Systems"
    assert doc.find_products("11923")[0].name == "Windows Server 2022"


def test_vulnerability_views(cvrf_json):
    doc = CvrfDocument(cvrf_json)
    v = doc.find_cve("cve-2025-62215")
    assert v is not None
    assert v.title == "Windows Kernel Elevation of Privilege Vulnerability"
    assert v.max_severity == "Important"
    assert v.impacts == ["Elevation of Privilege"]
    assert v.exploit_status == {"publicly_disclosed": "No", "exploited": "Yes",
                                "latest_software_release": "Exploitation Detected"}
    assert v.exploited is True and v.publicly_disclosed is False
    assert v.max_base_score == 7.0
    assert v.tags == ["Windows Kernel"] and v.cna == "Microsoft"
    assert v.customer_action_required == "Yes"
    assert "race condition" in v.description
    assert v.cwe[0]["id"] == "CWE-362"
    kbs = v.kb_articles()
    by_kb = {g["kb"]: g for g in kbs}
    assert by_kb["5068791"]["supersedence"] == "5066586"
    assert by_kb["5068791"]["restart_required"] == "Yes"
    assert by_kb["5068791"]["fixed_builds"] == ["10.0.17763.8027"]
    assert by_kb["5068791"]["support_url"] == "https://support.microsoft.com/help/5068791"
    assert "Windows Server 2019" in by_kb["5068791"]["products"]
    assert by_kb["5068861"]["catalog_url"].endswith("q=KB5068861")
    assert v.has_kb("KB5068861") and not v.has_kb("KB1")


def test_remediation_type_labels(cvrf_json):
    doc = CvrfDocument(cvrf_json)
    v = doc.find_cve("CVE-2025-62215")
    types = {r.type for r in v.remediations()}
    assert {"Vendor Fix", "Release Notes", "Known Issue"} <= types
    mariner = doc.find_cve("CVE-2024-25621")
    assert mariner.exploit_status == {}
    assert mariner.exploited is None
    assert any(r.fixed_build == "1.6.26-13" for r in mariner.remediations())


def test_kb_index_and_lookups(cvrf_json):
    doc = CvrfDocument(cvrf_json)
    idx = doc.kb_index()
    e = idx["5068861"]
    assert set(e["cves"]) == {"CVE-2025-62215", "CVE-2025-60724"}
    assert e["exploited_cves"] == ["CVE-2025-62215"]
    assert e["max_severity"] == "Critical"
    assert "10.0.26100.7171" in e["fixed_builds"]
    assert [v.cve for v in doc.find_by_kb("5068861")] == ["CVE-2025-60724", "CVE-2025-62215"] or \
        {v.cve for v in doc.find_by_kb("5068861")} == {"CVE-2025-60724", "CVE-2025-62215"}
    prods, vulns = doc.find_by_product("Windows Server 2022$")
    assert [p.product_id for p in prods] == ["11923"]
    assert {v.cve for v in vulns} >= {"CVE-2025-62215", "CVE-2025-60724"}


def test_to_dict_shape(cvrf_json):
    doc = CvrfDocument(cvrf_json)
    d = doc.find_cve("CVE-2025-62215").to_dict()
    assert d["document_id"] == "2025-Nov"
    ap = {p["product_id"]: p for p in d["affected_products"]}
    assert ap["11923"]["kbs"] == ["5068787", "5068840"]
    assert ap["11923"]["severity"] == "Important"
    assert d["kb_articles"] and d["remediations"]
    assert d["faq"]


def test_helpers():
    assert normalize_kb("KB5068861") == "5068861"
    assert normalize_kb("5068861") == "5068861"
    assert normalize_kb("Security Update") is None
    assert strip_html("<p>Hello&nbsp;<b>world</b></p>\n<p>two</p>") == "Hello world\ntwo"
