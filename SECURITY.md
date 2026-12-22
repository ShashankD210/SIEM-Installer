# Security Policy

## Supported Versions

Security fixes are currently applied to the latest code on the `main` branch.
Older snapshots and deployment artifacts are not guaranteed to receive updates.

## Reporting a Vulnerability

Please do not disclose suspected vulnerabilities in public issues.

Use GitHub's **Report a vulnerability** feature in the repository's Security tab
to send a private report. Include the affected component, reproduction steps,
potential impact, and any suggested mitigation. Do not include real credentials,
customer data, or sensitive production logs.

The maintainers will acknowledge reports as soon as practical and coordinate
validation, remediation, and disclosure with the reporter.

## Deployment Security Notes

- The Flask monitoring dashboard is intended for local access by default and
  binds to `127.0.0.1`. Do not expose it directly to an untrusted network.
- If remote access is required, place it behind a properly authenticated HTTPS
  reverse proxy and restrict network access with a firewall.
- Installer state, logs, and the Wazuh credential archive are created with
  restrictive permissions.
- TheHive and Cortex ports are bound to loopback by default. Configure a
  separately secured reverse proxy if remote access is required.
- Never commit credentials, API keys, private keys, or production event logs.
