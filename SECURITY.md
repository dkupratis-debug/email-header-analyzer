# Security Policy

## Reporting a vulnerability

Please report suspected vulnerabilities privately. Do not open a public GitHub issue, pull request, or discussion for a security report.

Use GitHub Security Advisories and private vulnerability reporting on this repository:

1. Open the repository **Security** tab: https://github.com/dkupratis-debug/email-header-analyzer/security
2. Open **Advisories**, then **Report a vulnerability** when private vulnerability reporting is available: https://github.com/dkupratis-debug/email-header-analyzer/security/advisories/new

Include a short description, the affected command or file, and reproduction steps that use a local or sample `.eml` file. Do not include real mailbox contents, credentials, or other sensitive data.

## Scope

`email-header-analyzer` is an offline command-line tool. It reads a local `.eml` file, a header dump, or stdin and prints an authentication, routing, and spoofing report. It does not connect to mail servers, call remote APIs, or upload message headers.

The fixtures in `samples/` are sanitized examples that use RFC 2606 names (`example.com`, `example.org`, `example.net`) and TEST-NET addresses only.
