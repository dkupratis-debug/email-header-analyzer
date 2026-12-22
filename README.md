# email-header-analyzer

[![CI](https://github.com/dkupratis-debug/email-header-analyzer/actions/workflows/ci.yml/badge.svg)](https://github.com/dkupratis-debug/email-header-analyzer/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

Python CLI that turns a raw `.eml` or header dump into an authentication, routing, and spoofing report for support engineering, IT/security triage, and deliverability troubleshooting.

## What & Why

Mail incidents usually start with a header paste: a user reports a phish, a ticket says "the message was late," or a sender asks why mail landed in spam. This tool reads those headers locally and answers the first questions a triage engineer asks:

- Did SPF, DKIM, and DMARC pass, and for which domains?
- What path did the message take, and where did it stall?
- Do `From`, `Return-Path`, `Reply-To`, and the display name agree?

It uses only the Python standard library, so it can run on a jump host, in CI, or next to a mailbox export without extra packages.

## Demo

<picture>
  <source srcset="assets/demo-poster.png" media="(prefers-reduced-motion: reduce)">
  <img src="assets/demo.gif" alt="Terminal demo analyzing a spoofed message and a delayed relay">
</picture>

The recording uses live CLI output from `samples/spoofed_phish.eml` and `samples/delayed_relay.eml`.

## Quickstart

Requires Python 3.10 or newer.

```bash
git clone https://github.com/dkupratis-debug/email-header-analyzer.git
cd email-header-analyzer
python -m pip install -e ".[dev]"
email-header-analyzer samples/clean_legitimate.eml
```

You can also run the module directly:

```bash
python -m email_header_analyzer samples/spoofed_phish.eml
```

## CLI Usage & Sample Output

```text
usage: email-header-analyzer [-h] [--json] [--strict] [--version] path

Analyze raw email headers for SPF/DKIM/DMARC, hop delays, and spoofing indicators.

positional arguments:
  path        Path to a raw .eml or header file, or '-' to read stdin

options:
  -h, --help  show this help message and exit
  --json      Emit machine-readable JSON instead of the text report
  --strict    Exit with status 1 when high-severity findings are present
  --version   show program's version number and exit
```

Analyze a file, a header-only dump, or stdin:

```bash
email-header-analyzer samples/spoofed_phish.eml
email-header-analyzer headers.txt --json
cat samples/delayed_relay.eml | email-header-analyzer - --strict
```

`--strict` is meant for automated triage: the process exits `1` when any high-severity finding is present, and `0` otherwise. Missing files exit `2`.

Example report from `samples/spoofed_phish.eml`:

```text
Email Header Analyzer
=====================

Message Overview
----------------
From        : "Payroll Desk <payroll@example.com>" <notice@example.net>
To          : Bob Example <bob@example.org>
Subject     : Urgent: confirm your payroll details
Date        : Tue, 22 Dec 2026 16:12:40 +0000
Message-ID  : <spoofed-phish-001@example.net>
Return-Path : bounce@example.org
Reply-To    : accounts@example.org

Authentication
--------------
Check  Result  Domain       Source                  Detail
-----  ------  -----------  ----------------------  --------------------------------------
SPF    fail    example.org  Authentication-Results  smtp.mailfrom=example.org
DKIM   fail    example.net  Authentication-Results  header.d=example.net; header.s=default
DMARC  fail    example.net  Authentication-Results  header.from=example.net

Delivery Hops (origin → recipient)
----------------------------------
#  From                 By              Proto  TLS  Timestamp                  Delay  Flags
-  -------------------  --------------  -----  ---  -------------------------  -----  -----
1  unknown.example.net  mx.example.org  ESMTP  no   2026-12-22T16:12:44+00:00  —

Findings
--------
[HIGH] display_name_email_spoof
  Display name contains a different email address
[HIGH] dkim_fail
  DKIM fail
[HIGH] dmarc_fail
  DMARC fail
[HIGH] from_return_path_mismatch
  From and Return-Path domains differ
[HIGH] spf_fail
  SPF fail
[WARNING] from_reply_to_mismatch
  From and Reply-To domains differ

Verdict
-------
SUSPICIOUS — 5 high-severity finding(s) indicate spoofing or authentication failure.
```

JSON output includes `overview`, `authentication`, `hops`, `total_transit_seconds`, `findings`, `verdict`, and `high_severity_count`.

## Checks Implemented

**Authentication.** Parses `Authentication-Results`, `ARC-Authentication-Results`, `Received-SPF`, and `DKIM-Signature`. Reports SPF, DKIM, and DMARC as `pass`, `fail`, `softfail`, `neutral`, `temperror`, `permerror`, or `none`, with domain and source context. When several `Authentication-Results` headers are present, the topmost (receiving MTA) verdict is used.

**Hop chain and latency.** Reads every `Received` header, reverses them into origin → recipient order, and extracts `from` / `by` hosts, protocol, TLS, timestamp, per-hop delay, and total transit time. Negative deltas are reported as clock skew. Hops slower than 60 seconds are flagged. Unreadable timestamps stay visible and do not abort the report.

**Spoofing and anomaly flags.**

| Severity | Check |
| --- | --- |
| high | `From` vs `Return-Path` domain mismatch |
| high | Display name embeds a different email address |
| high | SPF, DKIM, or DMARC `fail` / `permerror` |
| warning | `From` vs `Reply-To` domain mismatch |
| warning | Display name embeds a mismatched domain |
| warning | Missing SPF, DKIM, or DMARC result |
| warning | SPF/DKIM/DMARC `softfail`, `temperror`, or `neutral` |
| warning | Hop delay over 60 seconds |
| warning | Negative hop delay (clock skew) |
| warning | No `Received` headers |
| info | Unreadable hop timestamp |

Sample messages in `samples/` use RFC 2606 names (`example.com`, `example.org`, `example.net`) and TEST-NET addresses (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) only.

## Project Structure

```text
.
├── assets/                     # Demo GIF and reduced-motion poster
├── samples/                    # Sanitized .eml fixtures
│   ├── clean_legitimate.eml
│   ├── spoofed_phish.eml
│   └── delayed_relay.eml
├── src/email_header_analyzer/  # Package and CLI
├── tests/                      # pytest suite
├── scripts/render_demo.py      # Rebuilds the demo assets from CLI output
├── .github/workflows/ci.yml
├── pyproject.toml
└── README.md
```

## Tech Stack

- Python 3.10+ standard library (`email`, `argparse`, `json`, `datetime`, `re`, `dataclasses`, `pathlib`)
- pytest and Ruff for tests and linting
- GitHub Actions on Python 3.11 and 3.12

## License

MIT © 2026 Dave Kupratis. See [LICENSE](LICENSE).
