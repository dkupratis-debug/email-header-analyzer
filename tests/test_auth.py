from email_header_analyzer.auth import (
    parse_authentication_results,
    parse_dkim_signature,
    parse_received_spf,
)


def test_parse_authentication_results_extracts_domains():
    header = (
        "mx.example.org; spf=softfail smtp.mailfrom=bounce@example.net; "
        "dkim=pass header.d=example.com header.s=mail; "
        "dmarc=fail header.from=example.org"
    )
    parsed = parse_authentication_results(header, "Authentication-Results")
    checks = {check.mechanism: check for check in parsed}
    assert checks["spf"].result == "softfail"
    assert checks["spf"].domain == "example.net"
    assert checks["dkim"].result == "pass"
    assert checks["dkim"].domain == "example.com"
    assert checks["dmarc"].result == "fail"
    assert checks["dmarc"].domain == "example.org"


def test_parse_received_spf_and_dkim_signature():
    spf = parse_received_spf(
        "neutral (mx.example.org: no SPF record) client-ip=192.0.2.9; "
        "envelope-from=alice@example.com; helo=mail.example.com;"
    )
    assert spf.result == "neutral"
    assert spf.domain == "example.com"

    signature = parse_dkim_signature(
        "v=1; a=rsa-sha256; d=example.com; s=selector1; i=@example.com; bh=abc; b=def"
    )
    assert signature.domain == "example.com"
    assert signature.selector == "selector1"
    assert signature.algorithm == "rsa-sha256"
