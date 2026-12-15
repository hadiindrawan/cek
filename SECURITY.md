# Security policy

cek is a security tool, so reports about it are welcome and taken seriously.

## What to report

- A way to get a malicious skill, plugin or MCP server past cek's checks (a bypass).
- A way to make cek itself do harm: run code from a scanned extension, write outside its own state folder, or corrupt Claude Code's settings.
- Anything that makes cek send data anywhere. cek is meant to be fully offline.

False positives and missing rules for well-known techniques are better as normal issues.

## How to report

Please report privately through GitHub: open the repository's **Security** tab and choose **Report a vulnerability**. Include the cek version (`cek --version`), your operating system, and a minimal example. Please do not open a public issue for a bypass until a fix is released.

You can expect a first reply within 7 days. Once a fix is ready, it is released and the advisory is published with credit to you, unless you prefer otherwise.

## Supported versions

Only the latest release gets security fixes while cek is below 1.0.

## Scope notes

cek reads patterns; it does not run or fully analyse code. Some evasion is expected and documented in the README under "Limits". A report is still useful when it shows a simple, general technique that the rules should catch.
