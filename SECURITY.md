# Security Policy

## Supported Versions

Security fixes are applied to the latest release only.

| Version | Supported          |
| ------- | ------------------ |
| 5.x     | :white_check_mark: |
| < 5.0   | :x:                |

## Reporting a Vulnerability

SPSWakeUp runs with elevated rights on SharePoint servers: it edits the HOSTS file and the registry, and registers a scheduled task that runs under an administrator account. We take vulnerabilities seriously.

**Please do not open a public GitHub issue for security vulnerabilities.**

Use the **GitHub Security Advisories** form (preferred): open the repository's **Security** tab and choose **Report a vulnerability**.

When reporting, please include:

- a description of the issue and its impact;
- steps to reproduce;
- affected version(s) and environment (SPSWakeUp, PowerShell and SharePoint versions).

Do not attach real data (server names, URLs, account names, logs): replace it with made-up values.

We will acknowledge the report, investigate, and coordinate a fix and disclosure timeline with you.
