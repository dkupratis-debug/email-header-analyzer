from __future__ import annotations

import json

from email_header_analyzer.analyzer import analyze_message
from email_header_analyzer.cli import main


def test_clean_legitimate_text_and_json(clean_eml, capsys):
    assert main([str(clean_eml)]) == 0
    text = capsys.readouterr().out
    assert "Message Overview" in text
    assert "Authentication" in text
    assert "Delivery Hops" in text
    assert "Findings" in text
    assert "Verdict" in text
    assert "CLEAN" in text
    assert "alice@example.com" in text

    assert main([str(clean_eml), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["verdict"] == "clean"
    assert payload["authentication"]["spf"]["result"] == "pass"
    assert payload["authentication"]["spf"]["domain"] == "example.com"
    assert payload["authentication"]["dkim"]["result"] == "pass"
    assert payload["authentication"]["dmarc"]["result"] == "pass"
    assert payload["high_severity_count"] == 0
    assert payload["hops"]
    assert payload["hops"][0]["from_host"] == "laptop.example.com"
    delays = [hop["delay_seconds"] for hop in payload["hops"] if hop["delay_seconds"] is not None]
    assert delays
    assert all(delay <= 1 for delay in delays)


def test_clean_legitimate_strict_exits_zero(clean_eml):
    assert main([str(clean_eml), "--strict"]) == 0


def test_spoofed_phish_flags_and_strict(spoofed_eml, capsys):
    assert main([str(spoofed_eml)]) == 0
    text = capsys.readouterr().out
    assert "SUSPICIOUS" in text
    assert "from_return_path_mismatch" in text
    assert "display_name_email_spoof" in text
    assert "SPF" in text and "fail" in text

    assert main([str(spoofed_eml), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    codes = {finding["code"] for finding in payload["findings"]}
    assert "from_return_path_mismatch" in codes
    assert "from_reply_to_mismatch" in codes
    assert "display_name_email_spoof" in codes
    assert "spf_fail" in codes
    assert "dkim_fail" in codes
    assert "dmarc_fail" in codes
    assert payload["verdict"] == "suspicious"
    assert payload["overview"]["from_domain"] == "example.net"
    assert payload["overview"]["return_path_domain"] == "example.org"
    assert payload["overview"]["reply_to_domain"] == "example.org"
    assert payload["authentication"]["spf"]["result"] == "fail"
    assert payload["authentication"]["dkim"]["result"] == "fail"
    assert payload["authentication"]["dmarc"]["result"] == "fail"

    assert main([str(spoofed_eml), "--strict"]) == 1


def test_delayed_relay_latency_and_skew(delayed_eml, capsys):
    result = analyze_message(delayed_eml.read_bytes())
    assert result.authentication["spf"]["result"] == "pass"
    assert result.authentication["dkim"]["result"] == "pass"
    assert result.authentication["dmarc"]["result"] == "pass"
    slow = [hop for hop in result.hops if hop.slow]
    skewed = [hop for hop in result.hops if hop.clock_skew]
    assert slow, "expected a hop slower than 60s"
    assert slow[0].delay_seconds is not None
    assert 800 <= slow[0].delay_seconds <= 900
    assert skewed, "expected a negative clock-skew hop"
    assert result.verdict == "attention"
    assert result.high_severity_count == 0

    assert main([str(delayed_eml)]) == 0
    text = capsys.readouterr().out
    assert "ATTENTION" in text
    assert "slow_hop" in text
    assert "clock_skew" in text

    assert main([str(delayed_eml), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    codes = {finding["code"] for finding in payload["findings"]}
    assert "slow_hop" in codes
    assert "clock_skew" in codes
    assert payload["authentication"]["spf"]["result"] == "pass"
    assert payload["total_transit_seconds"] is not None
    assert payload["total_transit_seconds"] > 800

    assert main([str(delayed_eml), "--strict"]) == 0


def test_json_schema_keys(clean_eml, capsys):
    assert main([str(clean_eml), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    for key in (
        "overview",
        "authentication",
        "hops",
        "total_transit_seconds",
        "findings",
        "verdict",
        "verdict_summary",
        "high_severity_count",
    ):
        assert key in payload
    for mechanism in ("spf", "dkim", "dmarc"):
        check = payload["authentication"][mechanism]
        assert set(check) >= {"mechanism", "result", "domain", "detail", "source"}
        assert check["result"] in {
            "pass",
            "fail",
            "softfail",
            "neutral",
            "temperror",
            "permerror",
            "none",
        }
    hop = payload["hops"][0]
    assert set(hop) >= {
        "index",
        "from_host",
        "by_host",
        "protocol",
        "tls",
        "timestamp",
        "delay_seconds",
        "clock_skew",
        "slow",
    }
