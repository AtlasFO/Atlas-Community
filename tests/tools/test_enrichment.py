"""Tests for tools/enrichment.py — API key graceful degradation and mocked HTTP."""
import pytest
import httpx
from unittest.mock import patch, MagicMock


def _resp(status, data):
    m = MagicMock()
    m.status_code = status
    m.json.return_value = data
    return m


# httpx is imported inside each tool function, so patch at the httpx module level
HTTP_PATCH = "httpx.request"


class TestVtLookupHash:
    def test_no_key_degrades_gracefully(self, monkeypatch):
        monkeypatch.delenv("VIRUSTOTAL_API_KEY", raising=False)
        from tools.enrichment import vt_lookup_hash
        r = vt_lookup_hash("abc123")
        assert r["success"] is False
        assert "API key" in r["error"]

    def test_hash_found(self, monkeypatch):
        monkeypatch.setenv("VIRUSTOTAL_API_KEY", "testkey")
        attrs = {
            "last_analysis_stats": {"malicious": 10, "undetected": 60},
            "meaningful_name": "malware.exe",
        }
        with patch(HTTP_PATCH, return_value=_resp(200, {"data": {"attributes": attrs}})):
            from tools.enrichment import vt_lookup_hash
            r = vt_lookup_hash("deadbeef" * 8)
        assert r["success"] is True
        assert r["found"] is True
        assert r["malicious"] == 10

    def test_hash_not_found_404(self, monkeypatch):
        monkeypatch.setenv("VIRUSTOTAL_API_KEY", "testkey")
        with patch(HTTP_PATCH, return_value=_resp(404, {})):
            from tools.enrichment import vt_lookup_hash
            r = vt_lookup_hash("ab" * 32)
        assert r["success"] is True
        assert r["found"] is False

    @pytest.mark.parametrize("value", ["/case/export/svc_update.exe", "svc_update.exe", "ab" * 31, "sha256:" + "ab" * 32])
    def test_a_value_that_is_no_digest_is_refused_before_any_request(self, monkeypatch, value):
        """A path or a name sent as the hash would come back as "not found",
        an answer about a file the service was never asked about."""
        monkeypatch.setenv("VIRUSTOTAL_API_KEY", "testkey")
        with patch(HTTP_PATCH, side_effect=AssertionError("no request")) as sent:
            from tools.enrichment import vt_lookup_hash
            r = vt_lookup_hash(value)
        assert r["success"] is False and "found" not in r and not sent.called
        assert "not an MD5, SHA-1 or SHA-256" in r["error"] and "hash.hash_file" in r["error"]

    @pytest.mark.parametrize("value", ["ab" * 16, "AB" * 20, " " + "ab" * 32 + "\n"])
    def test_each_digest_length_is_looked_up(self, monkeypatch, value):
        monkeypatch.setenv("VIRUSTOTAL_API_KEY", "testkey")
        with patch(HTTP_PATCH, return_value=_resp(404, {})) as sent:
            from tools.enrichment import vt_lookup_hash
            r = vt_lookup_hash(value)
        assert r == {"success": True, "found": False, "hash": value.strip(), "message": "Not found in VirusTotal."}
        assert sent.call_args.args[1].endswith("/files/" + value.strip())


class TestOtxLookup:
    def test_no_key_degrades(self, monkeypatch):
        monkeypatch.delenv("OTX_API_KEY", raising=False)
        from tools.enrichment import otx_lookup
        r = otx_lookup("1.2.3.4", "IPv4")
        assert r["success"] is False
        assert "API key" in r["error"]

    def test_unknown_type(self, monkeypatch):
        monkeypatch.setenv("OTX_API_KEY", "k")
        from tools.enrichment import otx_lookup
        r = otx_lookup("x", "bogus")
        assert r["success"] is False

    def test_pulse_summary(self, monkeypatch):
        monkeypatch.setenv("OTX_API_KEY", "k")
        body = {"pulse_info": {"count": 2, "pulses": [
            {"tags": ["apt"], "malware_families": ["Emotet"]},
            {"tags": ["c2"], "malware_families": []},
        ]}}
        with patch(HTTP_PATCH, return_value=_resp(200, body)):
            from tools.enrichment import otx_lookup
            r = otx_lookup("evil.example", "domain")
        assert r["success"] is True
        assert r["pulse_count"] == 2
        assert "Emotet" in r["malware_families"]


class TestUrlscanSearch:
    def test_no_key(self, monkeypatch):
        monkeypatch.delenv("URLSCAN_API_KEY", raising=False)
        from tools.enrichment import urlscan_search
        assert urlscan_search("domain:x")["success"] is False


class TestMispLookup:
    def test_not_configured(self, monkeypatch):
        monkeypatch.delenv("MISP_URL", raising=False)
        monkeypatch.delenv("MISP_API_KEY", raising=False)
        from tools.enrichment import misp_lookup
        assert misp_lookup("1.2.3.4")["success"] is False


class TestEnrichmentStatus:
    def test_reports_new_services(self):
        from tools.enrichment import enrichment_status
        s = enrichment_status()
        for key in ("otx", "urlscan", "misp", "whois"):
            assert key in s

    def test_machinae_counts_only_when_it_starts(self):
        """A machinae that resolves and dies on an import is not available."""
        import tools.enrichment as enrichment
        with patch.object(enrichment.shutil, "which", return_value="/usr/local/bin/machinae"):
            assert enrichment.enrichment_status()["machinae"] is True
            with patch("core.paths.program_fault",
                       return_value="its Python module demo_absent_module is not installed") as fault:
                assert enrichment.enrichment_status()["machinae"] is False
            fault.assert_called_once_with("/usr/local/bin/machinae")
        with patch.object(enrichment.shutil, "which", return_value=None):
            assert enrichment.enrichment_status()["machinae"] is False


class TestVtLookupIp:
    def test_no_key_degrades(self, monkeypatch):
        monkeypatch.delenv("VIRUSTOTAL_API_KEY", raising=False)
        from tools.enrichment import vt_lookup_ip
        r = vt_lookup_ip("1.2.3.4")
        assert r["success"] is False

    def test_ip_lookup(self, monkeypatch):
        monkeypatch.setenv("VIRUSTOTAL_API_KEY", "testkey")
        attrs = {"last_analysis_stats": {"malicious": 5, "undetected": 70}}
        with patch(HTTP_PATCH, return_value=_resp(200, {"data": {"attributes": attrs}})):
            from tools.enrichment import vt_lookup_ip
            r = vt_lookup_ip("1.2.3.4")
        assert r["success"] is True
        assert r["ip"] == "1.2.3.4"


class TestVtLookupDomain:
    def test_no_key_degrades(self, monkeypatch):
        monkeypatch.delenv("VIRUSTOTAL_API_KEY", raising=False)
        from tools.enrichment import vt_lookup_domain
        r = vt_lookup_domain("evil.com")
        assert r["success"] is False

    def test_domain_lookup(self, monkeypatch):
        monkeypatch.setenv("VIRUSTOTAL_API_KEY", "testkey")
        attrs = {"last_analysis_stats": {"malicious": 3, "undetected": 80}}
        with patch(HTTP_PATCH, return_value=_resp(200, {"data": {"attributes": attrs}})):
            from tools.enrichment import vt_lookup_domain
            r = vt_lookup_domain("evil.com")
        assert r["success"] is True
        assert r["domain"] == "evil.com"


class TestVtLookupUrl:
    def test_no_key_degrades(self, monkeypatch):
        monkeypatch.delenv("VIRUSTOTAL_API_KEY", raising=False)
        from tools.enrichment import vt_lookup_url
        r = vt_lookup_url("https://bit.ly/evil")
        assert r["success"] is False

    def test_not_found_is_a_real_answer(self, monkeypatch):
        monkeypatch.setenv("VIRUSTOTAL_API_KEY", "testkey")
        with patch(HTTP_PATCH, return_value=_resp(404, {})):
            from tools.enrichment import vt_lookup_url
            r = vt_lookup_url("https://bit.ly/never-scanned")
        assert r["success"] is True
        assert r["found"] is False
        assert "urlscan_submit_scan" in r["message"]

    def test_found_returns_final_url_after_redirects(self, monkeypatch):
        monkeypatch.setenv("VIRUSTOTAL_API_KEY", "testkey")
        attrs = {
            "last_analysis_stats": {"malicious": 5, "undetected": 70},
            "last_final_url": "https://evil.example/landing",
        }
        with patch(HTTP_PATCH, return_value=_resp(200, {"data": {"attributes": attrs}})):
            from tools.enrichment import vt_lookup_url
            r = vt_lookup_url("https://bit.ly/evil")
        assert r["success"] is True
        assert r["found"] is True
        assert r["final_url"] == "https://evil.example/landing"
        assert r["malicious"] == 5


class TestUrlscanSubmitScan:
    def test_no_key_degrades(self, monkeypatch):
        monkeypatch.delenv("URLSCAN_API_KEY", raising=False)
        from tools.enrichment import urlscan_submit_scan
        r = urlscan_submit_scan("https://bit.ly/evil")
        assert r["success"] is False

    def test_refuses_public_visibility(self, monkeypatch):
        monkeypatch.setenv("URLSCAN_API_KEY", "testkey")
        from tools.enrichment import urlscan_submit_scan
        r = urlscan_submit_scan("https://bit.ly/evil", visibility="public")
        assert r["success"] is False
        assert "public" in r["error"]

    def test_submits_unlisted_by_default(self, monkeypatch):
        monkeypatch.setenv("URLSCAN_API_KEY", "testkey")
        body = {"uuid": "abc-123", "result": "https://urlscan.io/result/abc-123/"}
        with patch(HTTP_PATCH, return_value=_resp(200, body)) as m:
            from tools.enrichment import urlscan_submit_scan
            r = urlscan_submit_scan("https://bit.ly/evil")
        assert r["success"] is True
        assert r["uuid"] == "abc-123"
        assert r["visibility"] == "unlisted"
        assert m.call_args.kwargs["json"]["visibility"] == "unlisted"


class TestUrlscanFetchResult:
    def test_no_key_degrades(self, monkeypatch):
        monkeypatch.delenv("URLSCAN_API_KEY", raising=False)
        from tools.enrichment import urlscan_fetch_result
        r = urlscan_fetch_result("abc-123")
        assert r["success"] is False

    def test_still_processing_is_not_a_failure(self, monkeypatch):
        monkeypatch.setenv("URLSCAN_API_KEY", "testkey")
        with patch(HTTP_PATCH, return_value=_resp(404, {})):
            from tools.enrichment import urlscan_fetch_result
            r = urlscan_fetch_result("abc-123")
        assert r["success"] is True
        assert r["found"] is False

    def test_completed_scan_returns_final_url(self, monkeypatch):
        monkeypatch.setenv("URLSCAN_API_KEY", "testkey")
        body = {
            "page": {"url": "https://evil.example/landing", "domain": "evil.example",
                     "ip": "1.2.3.4", "country": "RU"},
            "task": {"url": "https://bit.ly/evil", "screenshotURL": "https://urlscan.io/shot.png"},
            "verdicts": {"overall": {"malicious": True, "score": 90}},
        }
        with patch(HTTP_PATCH, return_value=_resp(200, body)):
            from tools.enrichment import urlscan_fetch_result
            r = urlscan_fetch_result("abc-123")
        assert r["success"] is True
        assert r["found"] is True
        assert r["final_url"] == "https://evil.example/landing"
        assert r["malicious"] is True


class TestAbuseIpdb:
    def test_no_key_degrades(self, monkeypatch):
        monkeypatch.delenv("ABUSEIPDB_API_KEY", raising=False)
        from tools.enrichment import abuseipdb_check
        r = abuseipdb_check("1.2.3.4")
        assert r["success"] is False
        assert "API key" in r["error"]

    def test_ip_check(self, monkeypatch):
        monkeypatch.setenv("ABUSEIPDB_API_KEY", "testkey")
        data = {"data": {"abuseConfidenceScore": 85, "totalReports": 10, "countryCode": "CN"}}
        with patch(HTTP_PATCH, return_value=_resp(200, data)):
            from tools.enrichment import abuseipdb_check
            r = abuseipdb_check("1.2.3.4")
        assert r["success"] is True
        assert r["abuse_confidence_score"] == 85


class TestHttpErrorsAreNotCleanVerdicts:
    """Every provider answers an error with a parseable JSON body whose
    statistics block is simply absent. Read only as a payload, that is shaped
    exactly like "no engine flagged this indicator" — a false negative
    presented as a clean verdict. These pin the failure open."""

    @pytest.fixture(autouse=True)
    def _fast(self, monkeypatch):
        # One attempt: retry/backoff timing is covered separately.
        monkeypatch.setattr("tools.enrichment._MAX_ATTEMPTS", 1)

    @pytest.mark.parametrize("status", [401, 403])
    def test_rejected_key_is_a_failure_not_zero_detections(self, monkeypatch, status):
        monkeypatch.setenv("VIRUSTOTAL_API_KEY", "expired")
        body = {"error": {"code": "WrongCredentialsError", "message": "Wrong key"}}
        with patch(HTTP_PATCH, return_value=_resp(status, body)):
            from tools.enrichment import vt_lookup_hash
            r = vt_lookup_hash("deadbeef" * 8)
        assert r["success"] is False
        assert r["http_status"] == status
        assert "malicious" not in r          # never a verdict
        assert "key" in r["error"].lower()

    def test_rate_limit_is_a_failure_not_zero_detections(self, monkeypatch):
        monkeypatch.setenv("VIRUSTOTAL_API_KEY", "k")
        with patch(HTTP_PATCH, return_value=_resp(429, {"error": {}})):
            from tools.enrichment import vt_lookup_hash
            r = vt_lookup_hash("deadbeef" * 8)
        assert r["success"] is False
        assert r["http_status"] == 429
        assert "malicious" not in r

    def test_server_error_is_a_failure(self, monkeypatch):
        monkeypatch.setenv("VIRUSTOTAL_API_KEY", "k")
        with patch(HTTP_PATCH, return_value=_resp(503, {})):
            from tools.enrichment import vt_lookup_ip
            r = vt_lookup_ip("1.2.3.4")
        assert r["success"] is False
        assert r["http_status"] == 503

    def test_otx_rejected_key_is_not_an_empty_pulse_list(self, monkeypatch):
        monkeypatch.setenv("OTX_API_KEY", "expired")
        with patch(HTTP_PATCH, return_value=_resp(403, {"detail": "bad key"})):
            from tools.enrichment import otx_lookup
            r = otx_lookup("1.2.3.4", "IPv4")
        assert r["success"] is False
        assert "pulse_count" not in r        # 0 pulses would read as "no intel"

    def test_abuseipdb_rejected_key_is_not_a_null_score(self, monkeypatch):
        monkeypatch.setenv("ABUSEIPDB_API_KEY", "expired")
        with patch(HTTP_PATCH, return_value=_resp(401, {"errors": [{"detail": "x"}]})):
            from tools.enrichment import abuseipdb_check
            r = abuseipdb_check("1.2.3.4")
        assert r["success"] is False
        assert "abuse_confidence_score" not in r

    def test_unreadable_body_is_a_failure(self, monkeypatch):
        monkeypatch.setenv("VIRUSTOTAL_API_KEY", "k")
        broken = MagicMock()
        broken.status_code = 200
        broken.json.side_effect = ValueError("not json")
        with patch(HTTP_PATCH, return_value=broken):
            from tools.enrichment import vt_lookup_hash
            r = vt_lookup_hash("deadbeef" * 8)
        assert r["success"] is False
        assert "unreadable" in r["error"]

    def test_404_is_still_a_real_answer(self, monkeypatch):
        monkeypatch.setenv("VIRUSTOTAL_API_KEY", "k")
        with patch(HTTP_PATCH, return_value=_resp(404, {})):
            from tools.enrichment import vt_lookup_hash
            r = vt_lookup_hash("cd" * 32)
        assert r["success"] is True and r["found"] is False


class TestRateLimitRetry:
    def test_retries_then_succeeds(self, monkeypatch):
        monkeypatch.setenv("VIRUSTOTAL_API_KEY", "k")
        monkeypatch.setattr("tools.enrichment.time.sleep", lambda _s: None)
        ok = _resp(200, {"data": {"attributes": {
            "last_analysis_stats": {"malicious": 7, "undetected": 60}}}})
        throttled = _resp(429, {"error": {}})
        throttled.headers = {"Retry-After": "1"}
        with patch(HTTP_PATCH, side_effect=[throttled, throttled, ok]):
            from tools.enrichment import vt_lookup_hash
            r = vt_lookup_hash("deadbeef" * 8)
        assert r["success"] is True and r["malicious"] == 7

    def test_gives_up_with_a_clear_error(self, monkeypatch):
        monkeypatch.setenv("VIRUSTOTAL_API_KEY", "k")
        monkeypatch.setattr("tools.enrichment.time.sleep", lambda _s: None)
        throttled = _resp(429, {"error": {}})
        throttled.headers = {}
        with patch(HTTP_PATCH, return_value=throttled):
            from tools.enrichment import vt_lookup_hash
            r = vt_lookup_hash("deadbeef" * 8)
        assert r["success"] is False and r["http_status"] == 429
        assert "rate limit" in r["error"].lower()


class TestKeysReadAtCallTime:
    """A key added through the dashboard must take effect without a restart —
    it used to be captured into a module constant at import."""

    def test_key_set_after_import_is_picked_up(self, monkeypatch):
        monkeypatch.delenv("VIRUSTOTAL_API_KEY", raising=False)
        from tools.enrichment import vt_lookup_hash, enrichment_status
        assert vt_lookup_hash("abc")["success"] is False
        assert enrichment_status()["virustotal"] is False
        monkeypatch.setenv("VIRUSTOTAL_API_KEY", "added-later")
        assert enrichment_status()["virustotal"] is True

    def test_empty_string_counts_as_unset(self, monkeypatch):
        monkeypatch.setenv("VIRUSTOTAL_API_KEY", "   ")
        from tools.enrichment import enrichment_status
        assert enrichment_status()["virustotal"] is False


def _no_keys(monkeypatch):
    from tools.enrichment import KEY_VARS
    for names in KEY_VARS.values():
        for var in names:
            monkeypatch.delenv(var, raising=False)


def test_the_availability_marks_name_exactly_the_lookups_that_need_a_key(monkeypatch):
    """Drift pin: with every key unset each marked look-up answers "not
    configured" before any request, and an unmarked one reads no key."""
    import inspect
    from tools import enrichment as en
    from tools.tool_capabilities import AVAILABILITY_PROBES, _manifest_names
    _no_keys(monkeypatch)

    def no_network(*_a, **_k):
        raise AssertionError("a look-up without its key sent a request")
    monkeypatch.setattr(en, "_request_json", no_network)
    marked = {t for t, spec in AVAILABILITY_PROBES.items() if spec[0] == "tools.enrichment"}
    enrich = {t for t in _manifest_names() if t.startswith("enrich.")}
    assert len(marked) == 11 and marked <= enrich
    for tool in sorted(enrich):
        fn = getattr(en, tool.split(".", 1)[1])
        if tool in marked:
            params = inspect.signature(fn).parameters
            r = fn(**{n: "203.0.113.9" for n, p in params.items() if p.default is inspect.Parameter.empty})
            assert r["success"] is False and "not configured" in r["error"], tool
        else:
            source = inspect.getsource(fn)
            assert "_env(" not in source and "configured(" not in source, tool


def test_the_key_table_is_the_settings_table():
    from dashboard.config_osint import FIELDS
    from tools.enrichment import KEY_VARS
    assert {f["id"] for f in FIELDS} == set(KEY_VARS)
    assert ({f["key_var"] for f in FIELDS} | {f["url_var"] for f in FIELDS if "url_var" in f}
            == {var for names in KEY_VARS.values() for var in names})


def test_a_blank_key_counts_as_unset_everywhere(monkeypatch):
    from dashboard.config_osint import status
    from tools.enrichment import configured, enrichment_status
    _no_keys(monkeypatch)
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "   ")
    assert configured("virustotal") == "" and enrichment_status()["virustotal"] is False
    assert next(f for f in status()["fields"] if f["id"] == "virustotal")["key_set"] is False
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "test-key")
    assert configured("virustotal") == "VIRUSTOTAL_API_KEY" and enrichment_status()["virustotal"] is True
    monkeypatch.setenv("MISP_URL", "https://misp.example.com")
    assert configured("misp") == ""          # both variables or none
    monkeypatch.setenv("MISP_API_KEY", "test-key")
    assert configured("misp") == "MISP_URL, MISP_API_KEY"
