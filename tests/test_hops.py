from email_header_analyzer.hops import extract_hops, parse_received_header
from email_header_analyzer.parser import parse_message


def test_parse_received_extracts_tls_and_hosts():
    hop, timestamp = parse_received_header(
        "from outbound.example.com (outbound.example.com [192.0.2.40]) "
        "by mx.example.org with ESMTPS id ABC; Tue, 22 Dec 2026 15:00:01 +0000 (UTC)",
        index=1,
    )
    assert hop.from_host == "outbound.example.com"
    assert hop.by_host == "mx.example.org"
    assert hop.protocol == "ESMTPS"
    assert hop.tls is True
    assert timestamp is not None
    assert hop.timestamp_raw.startswith("Tue, 22 Dec 2026")


def test_hops_are_reversed_into_chronological_order():
    raw = (
        "Received: from mx.example.org by inbox.example.org with ESMTPS id 2; "
        "Tue, 22 Dec 2026 15:00:02 +0000\n"
        "Received: from outbound.example.com by mx.example.org with ESMTPS id 1; "
        "Tue, 22 Dec 2026 15:00:01 +0000\n"
        "From: alice@example.com\n"
        "\n"
    )
    hops, total = extract_hops(parse_message(raw.encode()))
    assert [hop.from_host for hop in hops] == ["outbound.example.com", "mx.example.org"]
    assert hops[1].delay_seconds == 1
    assert total == 1
