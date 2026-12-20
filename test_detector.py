from detector import analyze_url


def test_safe_url():
    res = analyze_url("https://example.com")
    assert res["status"] == "Likely Safe"
    assert res["risk_score"] == 0


def test_malformed_ipv6_does_not_crash():
    res = analyze_url("https://example.com](https://example.com")
    assert res["status"] == "Suspicious"
    assert res["risk_score"] == 80


def test_blocklist_override():
    res = analyze_url("https://evil.test/login", custom_blocklist={"evil.test"})
    assert res["status"] == "Suspicious"
    assert res["risk_score"] == 100