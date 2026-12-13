# Security policy

## Supported versions

| Version | Status |
|---|---|
| v0.1.0 | Current experimental release. Reports are welcome on a best-effort basis |
| Other versions | No separate maintenance or security support commitment |

AfterDeny is intended for local research on synthetic data. Production deployment is not recommended. Read the [implementation limits](docs/LIMITATIONS.md) before running it. Keep credentials, transcripts, database files and working directories private.

## Report a vulnerability privately

Use **Security → Advisories → Report a vulnerability** on the GitHub repository when private reporting is enabled. If the option is unavailable, ask the maintainer to enable a private reporting channel using a public issue with no technical details. Wait for a private channel before sharing the report.

Include the version or commit, operating system, Python version, affected component, expected and observed behavior, and a minimal reproduction using disposable synthetic data. Explain the impact and any relevant assumptions. Omit real credentials, private records, raw transcripts and local account paths.

Please avoid public disclosure of sensitive details while the maintainer reviews the report. Do not test against third-party services or other people's data. Use [contributing guidance](CONTRIBUTING.md) for ordinary bugs and documentation questions.
