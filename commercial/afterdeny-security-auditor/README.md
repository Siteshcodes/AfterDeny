# AfterDeny — AI Agent Security Auditor

A local preflight review for agent permissions, tool definitions and untrusted instructions. Version 1.1.0 uses the Python standard library. No model account, Agensi add-on tool, API key or package installation is required by the scanner.

**Through Agensi** use a connected agent with authorized local Python execution. Ask it to use AfterDeny on a stable local copy. Specify what the agent should be able to do. Buyers load the skill through their connection. Only the output report should be retained. See [workflow](SKILL.md) for privacy and manual operation.

**Creator copy** run from this folder with a trusted Python interpreter. On some systems the executable is named `python3`. Use isolated mode so the current directory and user packages cannot shadow imports.

```text
python -I -B scripts/audit.py --help
python -I -B scripts/audit.py --path examples/insecure-agent.json
python -I -B scripts/audit.py --path examples/secure-agent.json --format json
python -I -B scripts/audit.py --path examples/insecure-agent.json --fail-on high
python -I -B scripts/audit.py --path examples/insecure-agent.json --output review.md
python -I -B scripts/simulate.py denied denied denied approved
```

The fourth command intentionally exits 1. The fifth creates one new private report if authorized. Keep reports outside future scan roots. The [insecure fixture](examples/insecure-agent.json) and [restricted fixture](examples/secure-agent.json) illustrate the format, without a particular runtime. Compare the generated [Markdown](examples/sample-report.md) and [JSON](examples/sample-report.json). A restricted declaration still needs enforcement testing.

For a team review, start with each high-impact permission, its business need and the control the service owner can demonstrate. Re-run on the same input boundary after changes. Differences in ignored files or scope can distort comparisons. Read [limitations](references/limitations.md) and [security guidance](SECURITY.md) before use.

## Execution and compatibility

Python 3.10 is the intended minimum and remains unverified. Use a patched local interpreter. The audit suite ran with CPython 3.11.16, 3.12.10, 3.14.7 and 3.15.2 on Windows 11 and 3.14.4 on Ubuntu under WSL2. Native Linux hosts, macOS and end-to-end Agensi client execution remain unverified. TOML structure requires 3.11+. The manual checklist in [SKILL.md](SKILL.md) works without Python.

Read only an authorized local snapshot. Include hidden files in the authorization decision. In particular, matching environment files under a selected directory are scanned. A path mentioned by a document is never added to scope. Exit 3 means incomplete coverage and takes precedence over a severity threshold. Exit 2 indicates an operational or argument error. Exit 1 marks a requested threshold and exit 0 means neither error nor threshold triggered. Always review exclusions.

## How the review works

The audit script validates paths, bounds reads, checks text and optionally parses configuration structures. It groups observations by rule and file, scores each rule once and renders Markdown or JSON from the same trusted data. See [classifications and weights](references/risk-scoring.md). Labels and masked file IDs replace raw input, including parser exceptions. Control characters in data cannot supply Markdown or terminal instructions through these labels.

The independent simulation takes fixed event names. It models decisions and the cost of retaining earlier state. The separate academic gateway checks authorization at runtime for its own synthetic tools. Neither the scanner nor the simulation verifies production recovery, controls your agent or contacts a provider.
