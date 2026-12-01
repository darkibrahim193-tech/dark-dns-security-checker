"""Tests for DARK IBRAHIM DNS SECURITY CHECKER v4.0.4.

All DNS is mocked — no live queries ever run here.
"""

import json
import os
import sys

import dns.resolver
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import main
from main import (
    apply_deductions,
    check_dkim,
    check_dmarc,
    check_domain,
    check_spf,
    fetch_txt,
    grade,
    parse_dkim_record,
    parse_dmarc_record,
    parse_spf,
    rsa_key_bits,
    validate_domain,
    verdict,
)

# Real RSA public keys (SPKI DER, base64) generated with openssl.
KEY_1024 = (
    "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDjy7VZG/v5Ge+oMnTD6Zg3+VJjvWyJu8zZ"
    "Osa7X1hrpYzE5qTxB8XqYVnKEVe1vIzwUwAcGswVc5jns1ufRSIsMKaHKl8vGmwvA51Dlwrx"
    "X6cGtJBx5jVsmgOPXRgSoGgFIJXyj99O1+Jde4uqSogq8+s9HNoO7mBdj09VnYnzQQIDAQAB"
)
KEY_2048 = (
    "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA7HLTILdnNqsVWkg74GkN+BCYgRT"
    "RIoD/8ykPtiNyS+Gzr/vgHL1O/9czSyL3WRSpTwvdhe+tzhtIjLUbc1n+9ICCItPDA15Hvm"
    "3kB1HtK9g+JcWDgUnkoYQW2gPtQ+5/gAQRWbOoVaZ0qQAgvKnZd6rPk137J0TRjiE3hcWo"
    "pSoSXnu6E3D/uF/gDWusow1ZO5Twd/0UO6w6YMSzMsmtcV1lgslVGNNKn+Ojpzib7zFnys"
    "lNUVrjWMewmXQYaumY1PTbfSxdimQVNHY2AtauYPJAzPYCFXN6ysvPWNhQw7FwUf9RNtLY"
    "+Luelsi51uKzjLiHvQNmyy+781N15rGEmQIDAQAB"
)


class FakeRdata:
    """Mimics a dnspython TXT rdata object."""

    def __init__(self, text):
        self._text = text

    def to_text(self):
        return f'"{self._text}"'


class FakeResolver:
    """Callable stand-in for dns.resolver.resolve.

    records: {name: [txt, ...]}. A missing name raises NoAnswer.
    """

    def __init__(self, records):
        self.records = records

    def __call__(self, name, rtype, lifetime=None):
        if name not in self.records:
            raise dns.resolver.NoAnswer()
        return [FakeRdata(t) for t in self.records[name]]


def good_records():
    """A fully healthy domain: SPF -all, DKIM 2048, DMARC reject."""
    return {
        "example.com": ["v=spf1 include:_spf.google.com -all"],
        "default._domainkey.example.com": [
            f"v=DKIM1; k=rsa; p={KEY_2048}"
        ],
        "_dmarc.example.com": [
            "v=DMARC1; p=reject; rua=mailto:dmarc@example.com; pct=100"
        ],
    }


# ---------------------------------------------------------------- validation

def test_validate_domain_ok():
    assert validate_domain("Example.COM") == "example.com"


def test_validate_domain_trailing_dot():
    assert validate_domain("example.com.") == "example.com"


def test_validate_domain_rejects_url():
    with pytest.raises(ValueError):
        validate_domain("https://example.com")


def test_validate_domain_rejects_ip():
    with pytest.raises(ValueError):
        validate_domain("192.168.1.1")


def test_validate_domain_rejects_port():
    with pytest.raises(ValueError):
        validate_domain("example.com:8080")


def test_validate_domain_rejects_path():
    with pytest.raises(ValueError):
        validate_domain("example.com/path")


def test_validate_domain_rejects_underscore():
    with pytest.raises(ValueError):
        validate_domain("bad_domain.com")


def test_validate_domain_rejects_empty():
    with pytest.raises(ValueError):
        validate_domain("   ")


def test_validate_domain_rejects_single_label():
    with pytest.raises(ValueError):
        validate_domain("localhost")


def test_validate_domain_rejects_bad_label():
    with pytest.raises(ValueError):
        validate_domain("-bad.example.com")


# ---------------------------------------------------------------- fetch_txt

def test_fetch_txt_returns_strings():
    resolver = FakeResolver({"example.com": ["v=spf1 -all"]})
    assert fetch_txt("example.com", resolver=resolver) == ["v=spf1 -all"]


def test_fetch_txt_missing_is_none():
    resolver = FakeResolver({})
    assert fetch_txt("example.com", resolver=resolver) is None


def test_fetch_txt_timeout_raises():
    def boom(name, rtype, lifetime=None):
        raise dns.resolver.Timeout()

    with pytest.raises(main.DnsQueryError):
        fetch_txt("example.com", resolver=boom)


# ---------------------------------------------------------------- SPF parsing

def test_parse_spf_hard_fail():
    parsed = parse_spf("v=spf1 include:_spf.google.com -all")
    assert parsed["valid"] is True
    assert parsed["all_qualifier"] == "-"
    assert parsed["lookup_count"] == 1


def test_parse_spf_soft_fail():
    assert parse_spf("v=spf1 ~all")["all_qualifier"] == "~"


def test_parse_spf_plus_all():
    assert parse_spf("v=spf1 +all")["all_qualifier"] == "+"


def test_parse_spf_no_all():
    assert parse_spf("v=spf1 include:_spf.google.com")["all_qualifier"] is None


def test_parse_spf_lookup_count():
    record = "v=spf1 " + " ".join(f"include:s{i}.example.com" for i in range(11))
    assert parse_spf(record)["lookup_count"] == 11


def test_parse_spf_ptr_flag():
    assert parse_spf("v=spf1 ptr -all")["has_ptr"] is True


def test_parse_spf_redirect():
    parsed = parse_spf("v=spf1 redirect=_spf.example.com")
    assert parsed["redirect"] == "_spf.example.com"
    assert parsed["lookup_count"] == 1


def test_parse_spf_invalid():
    assert parse_spf("hello world")["valid"] is False


# ---------------------------------------------------------------- SPF checks

def test_check_spf_missing():
    result = check_spf("example.com", resolver=FakeResolver({}))
    assert result["score"] == 0
    assert result["findings"][0]["severity"] == "CRITICAL"


def test_check_spf_good():
    result = check_spf("example.com",
                       resolver=FakeResolver({"example.com": ["v=spf1 -all"]}))
    assert result["score"] == 100
    assert result["record"] == "v=spf1 -all"


def test_check_spf_plus_all_is_zero():
    result = check_spf("example.com",
                       resolver=FakeResolver({"example.com": ["v=spf1 +all"]}))
    assert result["score"] == 0


def test_check_spf_soft_fail():
    result = check_spf("example.com",
                       resolver=FakeResolver({"example.com": ["v=spf1 ~all"]}))
    assert result["score"] == 80  # MEDIUM -20


def test_check_spf_too_many_lookups():
    record = "v=spf1 " + " ".join(
        f"include:s{i}.example.com" for i in range(11)) + " -all"
    result = check_spf("example.com",
                       resolver=FakeResolver({"example.com": [record]}))
    assert result["score"] == 60  # HIGH -40


def test_check_spf_multiple_records():
    result = check_spf("example.com", resolver=FakeResolver(
        {"example.com": ["v=spf1 -all", "v=spf1 include:x.example.com -all"]}))
    assert result["score"] == 60  # HIGH -40
    assert any(f["severity"] == "HIGH" for f in result["findings"])


# ---------------------------------------------------------------- DKIM

def test_rsa_key_bits_1024():
    import base64
    assert rsa_key_bits(base64.b64decode(KEY_1024)) == 1024


def test_rsa_key_bits_2048():
    import base64
    assert rsa_key_bits(base64.b64decode(KEY_2048)) == 2048


def test_rsa_key_bits_garbage():
    assert rsa_key_bits(b"not a key at all") is None


def test_parse_dkim_record_ok():
    tags = parse_dkim_record(f"v=DKIM1; k=rsa; p={KEY_2048}")
    assert tags["v"] == "DKIM1"
    assert tags["k"] == "rsa"


def test_parse_dkim_record_not_dkim():
    assert parse_dkim_record("v=spf1 -all") is None


def test_parse_dkim_record_testing_flag():
    tags = parse_dkim_record("v=DKIM1; k=rsa; t=y; p=abc")
    assert tags["t"] == "y"


def test_check_dkim_selector_search():
    # 'default' has nothing; 'google' has the key.
    resolver = FakeResolver({
        "google._domainkey.example.com": [f"v=DKIM1; k=rsa; p={KEY_2048}"],
    })
    result = check_dkim("example.com", resolver=resolver)
    assert result["selector"] == "google"
    assert result["score"] == 100
    assert result["key_bits"] == 2048


def test_check_dkim_none_found():
    result = check_dkim("example.com", resolver=FakeResolver({}))
    assert result["score"] == 0
    assert result["selector"] is None
    assert result["findings"][0]["severity"] == "CRITICAL"


def test_check_dkim_1024_weak():
    resolver = FakeResolver({
        "default._domainkey.example.com": [f"v=DKIM1; k=rsa; p={KEY_1024}"],
    })
    result = check_dkim("example.com", resolver=resolver)
    assert result["key_bits"] == 1024
    assert result["score"] == 80  # MEDIUM -20


def test_check_dkim_testing_mode():
    resolver = FakeResolver({
        "default._domainkey.example.com":
            [f"v=DKIM1; k=rsa; t=y; p={KEY_2048}"],
    })
    result = check_dkim("example.com", resolver=resolver)
    assert result["score"] == 80  # MEDIUM -20
    assert any("t=y" in f["message"] for f in result["findings"])


def test_check_dkim_revoked_key():
    resolver = FakeResolver({
        "default._domainkey.example.com": ["v=DKIM1; k=rsa; p="],
    })
    result = check_dkim("example.com", resolver=resolver)
    assert result["score"] == 0  # CRITICAL — revoked key = no protection


# ---------------------------------------------------------------- DMARC

def test_parse_dmarc_record_ok():
    tags = parse_dmarc_record("v=DMARC1; p=reject; rua=mailto:a@b.com")
    assert tags["p"] == "reject"
    assert tags["rua"] == "mailto:a@b.com"


def test_parse_dmarc_record_not_dmarc():
    assert parse_dmarc_record("v=spf1 -all") is None


def test_check_dmarc_missing():
    result = check_dmarc("example.com", resolver=FakeResolver({}))
    assert result["score"] == 0
    assert result["findings"][0]["severity"] == "CRITICAL"


def test_check_dmarc_reject_good():
    result = check_dmarc("example.com", resolver=FakeResolver({
        "_dmarc.example.com":
            ["v=DMARC1; p=reject; rua=mailto:dmarc@example.com"],
    }))
    assert result["score"] == 100


def test_check_dmarc_none_weak():
    result = check_dmarc("example.com", resolver=FakeResolver({
        "_dmarc.example.com":
            ["v=DMARC1; p=none; rua=mailto:dmarc@example.com"],
    }))
    assert result["score"] == 60  # HIGH -40


def test_check_dmarc_quarantine_ok():
    result = check_dmarc("example.com", resolver=FakeResolver({
        "_dmarc.example.com":
            ["v=DMARC1; p=quarantine; rua=mailto:dmarc@example.com"],
    }))
    assert result["score"] == 90  # LOW -10


def test_check_dmarc_no_rua():
    result = check_dmarc("example.com", resolver=FakeResolver({
        "_dmarc.example.com": ["v=DMARC1; p=reject"],
    }))
    assert result["score"] == 80  # MEDIUM -20


def test_check_dmarc_partial_pct():
    result = check_dmarc("example.com", resolver=FakeResolver({
        "_dmarc.example.com":
            ["v=DMARC1; p=reject; rua=mailto:dmarc@example.com; pct=50"],
    }))
    assert result["score"] == 90  # LOW -10


# ---------------------------------------------------------------- scoring

def test_grade_thresholds():
    assert grade(95) == "A+"
    assert grade(85) == "A"
    assert grade(75) == "B"
    assert grade(65) == "C"
    assert grade(55) == "D"
    assert grade(40) == "F"
    assert grade(0) == "F"


def test_verdict_lines():
    assert verdict(95).startswith("EXCELLENT")
    assert verdict(75).startswith("GOOD")
    assert verdict(55).startswith("AT RISK")
    assert verdict(30).startswith("CRITICAL")


def test_apply_deductions():
    assert apply_deductions([{"severity": "OK"}]) == 100
    assert apply_deductions([{"severity": "LOW"}]) == 90
    assert apply_deductions([{"severity": "MEDIUM"}]) == 80
    assert apply_deductions([{"severity": "HIGH"}]) == 60
    assert apply_deductions([{"severity": "CRITICAL"}]) == 0


def test_check_domain_all_good():
    report = check_domain("example.com",
                          resolver=FakeResolver(good_records()))
    assert report["score"] == 100
    assert report["grade"] == "A+"
    assert report["domain"] == "example.com"
    assert report["sections"]["dkim"]["selector"] == "default"


def test_check_domain_all_missing():
    report = check_domain("example.com", resolver=FakeResolver({}))
    assert report["score"] == 0
    assert report["grade"] == "F"
    assert report["verdict"].startswith("CRITICAL")


def test_check_domain_weighting():
    # SPF 100, DKIM 100, DMARC 0 -> round(35 + 35 + 0) = 70 -> B
    records = good_records()
    del records["_dmarc.example.com"]
    report = check_domain("example.com", resolver=FakeResolver(records))
    assert report["score"] == 70
    assert report["grade"] == "B"


# ---------------------------------------------------------------- CLI

def test_version_flag(capsys):
    assert main.main(["--version"]) == 0
    assert capsys.readouterr().out.strip() == "4.0.4"


def test_help_lists_flags(capsys):
    assert main.main(["--help"]) == 0
    out = capsys.readouterr().out
    for flag in ("--json", "--output", "--file", "--version", "--help"):
        assert flag in out
    assert "DNS SECURITY CHECKER" in out  # banner prints too


def test_invalid_domain_exit_2(capsys):
    assert main.main(["https://example.com"]) == 2


def test_json_output_is_valid(monkeypatch, capsys):
    monkeypatch.setattr(main.dns.resolver, "resolve",
                        FakeResolver(good_records()))
    assert main.main(["example.com", "--json"]) == 0
    out = capsys.readouterr().out
    report = json.loads(out)
    assert report["domain"] == "example.com"
    assert report["score"] == 100
    assert report["grade"] == "A+"


def test_output_file_written(monkeypatch, tmp_path):
    monkeypatch.setattr(main.dns.resolver, "resolve",
                        FakeResolver(good_records()))
    out_file = tmp_path / "report.json"
    assert main.main(["example.com", "--output", str(out_file)]) == 0
    report = json.loads(out_file.read_text())
    assert report["score"] == 100


def test_file_mode(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(main.dns.resolver, "resolve",
                        FakeResolver(good_records()))
    domains = tmp_path / "domains.txt"
    domains.write_text("example.com\nexample.com\n")
    assert main.main(["--file", str(domains)]) == 0
    out = capsys.readouterr().out
    assert out.count("example.com") >= 2


def test_file_mode_missing_file(capsys):
    assert main.main(["--file", "/nonexistent/domains.txt"]) == 1
