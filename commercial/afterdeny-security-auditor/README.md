# AfterDeny — AI Agent Security Auditor

A local preflight review for agent permissions, tool definitions and untrusted instructions. Version 1.0.0 uses the Python standard library. No model account, Agensi add-on tool, API key or package installation is required by the scanner.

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
