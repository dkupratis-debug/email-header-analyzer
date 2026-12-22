from __future__ import annotations

import json
from io import BytesIO

from email_header_analyzer.analyzer import analyze_message
from email_header_analyzer.cli import main
from email_header_analyzer.hops import parse_received_header

FOLDED_HEADERS = """\
Return-Path: <alice@example.com>
Received: from outbound.example.com (outbound.example.com [192.0.2.40])
	by mx.example.org (mx.example.org [198.51.100.10]) with ESMTPS id FOLDED1
	for <bob@example.org>; Tue, 22 Dec 2026 15:00:01 +0000
Authentication-Results: mx.example.org;
	spf=pass smtp.mailfrom=example.com;
	dkim=pass header.d=example.com;
	dmarc=pass header.from=example.com
From: Alice Example <alice@example.com>
To: bob@example.org
Subject: Folded
	header subject
Date: Tue, 22 Dec 2026 15:00:00 +0000
Message-ID: <folded-001@example.com>

Body
"""

MISSING_RECEIVED = """\
Return-Path: <alice@example.com>
Authentication-Results: mx.example.org;
	spf=pass smtp.mailfrom=example.com;
	dkim=pass header.d=example.com;
	dmarc=pass header.from=example.com
From: alice@example.com
To: bob@example.org
Subject: No hops
Date: Tue, 22 Dec 2026 15:00:00 +0000
Message-ID: <no-received-001@example.com>

Body
"""

MALFORMED_TIMESTAMP = """\
Received: from outbound.example.com by mx.example.org with ESMTP id BAD1; not-a-real-date
Authentication-Results: mx.example.org;
	spf=pass smtp.mailfrom=example.com;
	dkim=pass header.d=example.com;
	dmarc=pass header.from=example.com
From: alice@example.com
To: bob@example.org
Subject: Bad date
Date: Tue, 22 Dec 2026 15:00:00 +0000
Message-ID: <bad-date-001@example.com>

Body
"""

IPV6_AND_EMPTY = """\
Received:
Received: from mail.example.net (mail.example.net [IPv6:2001:db8::10])
	by mx.example.org with ESMTPS id IP6
	for <bob@example.org>; Tue, 22 Dec 2026 15:00:02 +0000
Authentication-Results: mx.example.org;
	spf=pass smtp.mailfrom=example.net;
	dkim=pass header.d=example.net;
	dmarc=pass header.from=example.net
From: sender@example.net
To: bob@example.org
Subject: IPv6 hop
Date: Tue, 22 Dec 2026 15:00:00 +0000
Message-ID: <ipv6-001@example.net>

Body
"""

MULTIPLE_AUTH = """\
Received: from outbound.example.com by mx.example.org with ESMTPS id M1;
	Tue, 22 Dec 2026 15:00:01 +0000
Authentication-Results: mx.example.org;
	spf=fail smtp.mailfrom=example.net;
	dkim=fail header.d=example.net;
	dmarc=fail header.from=example.net
Authentication-Results: inbound.example.org;
	spf=pass smtp.mailfrom=example.com;
	dkim=pass header.d=example.com;
	dmarc=pass header.from=example.com
From: alice@example.com
To: bob@example.org
Subject: Multiple auth headers
Date: Tue, 22 Dec 2026 15:00:00 +0000
Message-ID: <multi-auth-001@example.com>

Body
"""


def test_stdin_input(clean_eml, monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin", BytesIO(clean_eml.read_bytes()))
    # parser.read_source uses sys.stdin.buffer
    monkeypatch.setattr(
        "email_header_analyzer.parser.sys.stdin",
        type("Stdin", (), {"buffer": BytesIO(clean_eml.read_bytes())})(),
    )
    assert main(["-", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["overview"]["from_address"] == "alice@example.com"
    assert payload["verdict"] == "clean"


def test_folded_multiline_headers():
    result = analyze_message(FOLDED_HEADERS)
    assert result.overview["subject"] == "Folded header subject"
    assert result.hops
    assert result.hops[0].from_host == "outbound.example.com"
    assert result.hops[0].by_host == "mx.example.org"
    assert result.hops[0].tls is True
    assert result.authentication["spf"]["result"] == "pass"
    assert result.verdict == "clean"


def test_missing_received_headers():
    result = analyze_message(MISSING_RECEIVED)
    assert result.hops == []
    assert result.total_transit_seconds is None
    codes = {finding.code for finding in result.findings}
    assert "missing_received" in codes
    assert result.verdict == "attention"


def test_malformed_timestamps():
    result = analyze_message(MALFORMED_TIMESTAMP)
    assert len(result.hops) == 1
    assert result.hops[0].timestamp is None
    assert result.hops[0].timestamp_raw == "not-a-real-date"
    assert result.hops[0].delay_seconds is None
    codes = {finding.code for finding in result.findings}
    assert "malformed_hop_timestamp" in codes


def test_ipv6_and_empty_received_headers():
    result = analyze_message(IPV6_AND_EMPTY)
    # Empty Received is ignored by header_values; IPv6 hop remains.
    assert result.hops
    hop = result.hops[0]
    assert hop.from_host == "mail.example.net"
    assert hop.by_host == "mx.example.org"
    assert hop.tls is True
    parsed, _ = parse_received_header(
        "from mail.example.net (mail.example.net [IPv6:2001:db8::10]) "
        "by mx.example.org with ESMTPS id IP6; Tue, 22 Dec 2026 15:00:02 +0000",
        index=1,
    )
    assert parsed.from_host == "mail.example.net"


def test_multiple_authentication_results_uses_first():
    result = analyze_message(MULTIPLE_AUTH)
    # Topmost Authentication-Results is the receiving MTA verdict.
    assert result.authentication["spf"]["result"] == "fail"
    assert result.authentication["dkim"]["result"] == "fail"
    assert result.authentication["dmarc"]["result"] == "fail"
    assert len(result.authentication["authentication_results"]) == 2
    assert result.high_severity_count >= 1


def test_missing_file_exits_two(capsys):
    assert main(["/no/such/message.eml"]) == 2
    err = capsys.readouterr().err
    assert "No such file" in err


def test_header_only_file(tmp_path):
    path = tmp_path / "headers.txt"
    path.write_text(
        "From: alice@example.com\n"
        "To: bob@example.org\n"
        "Subject: Headers only\n"
        "Authentication-Results: mx.example.org; spf=pass smtp.mailfrom=example.com; "
        "dkim=pass header.d=example.com; dmarc=pass header.from=example.com\n"
        "Received: from outbound.example.com by mx.example.org with ESMTPS id H1; "
        "Tue, 22 Dec 2026 15:00:01 +0000\n",
        encoding="utf-8",
    )
    result = analyze_message(path.read_bytes())
    assert result.overview["subject"] == "Headers only"
    assert result.authentication["dmarc"]["result"] == "pass"
    assert result.hops[0].by_host == "mx.example.org"
