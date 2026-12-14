# v1.1 engineering audit — starting point

Reviewed 14 December 2026 on commercial/agensi-skill at c2dd0dd408a7e5468847a7839ac0d6c6ab47b854. No staged, unstaged or untracked changes. Conventional Commits in use. The research release is v0.1.0, the commercial baseline is 1.0.0. Only local Git inspection and tests were performed. The creator reports the live product is $5. Earlier $4.99 launch drafts and the original release report are historical.

## Evidence from source

| Area | Baseline status | Observation and consequence |
|---|---|---|
| Static scanner | Implemented and tested | [audit.py](afterdeny-security-auditor/scripts/audit.py) runs without sibling imports. Recognized grants, MCP startup settings, approval indicators and prompt phrases yield local recommendations. It cannot reconstruct effective access. |
| Ingestion | Implemented, insufficiently tested | checked and visit reject parent hops, static reparse points, links, hard links and special files. Reads are bounded and checked against open identity. Directory and output ancestor replacement remain risks. A last-byte growth probe can exceed the declared aggregate budget. No explicit descendant containment or mount check. |
| Structured parsing | Partial, potentially unsafe under load | JSON rejects duplicate keys but depth is checked after loading. TOML also decodes before depth checks. A valid key with the colon on the next line shifted JSON locations. A scalar root, a server list containing a number and a schema property with numeric type passed without a coverage gap. |
| Permission inference | Partial | Key normalization into a dictionary silently dropped an earlier shell grant when a differently cased key appeared later. Some absent gates may be supplied elsewhere. A declared gate earns limited score credit without independent verification. |
| Skill, YAML and environment parsing | Partial | Single-line patterns only, including SKILL.md. No YAML object construction, full frontmatter validation for target skills, inheritance resolution or archive ingestion. |
| Secret handling | Implemented, incomplete recall | Evidence is selected from constants. No source text or raw exception messages are needed. Synthetic HTTPS user information went undetected and a lowercase redaction marker was flagged. Avoid conflating detection with suppression of raw input. |
| Reporting | Implemented and tested, with gaps | File labels use a small public vocabulary plus digest. JSON and Markdown share output data. Missing classification, weak distinction between unknown and clean, and limited hostile control character tests. Scores cap at 100 and count each rule once across files. |
| Containment | Simulated | [simulate.py](afterdeny-security-auditor/scripts/simulate.py) projects the original operation table, argument rules and third denial into fixed events. State retention is a stipulated outcome. There is no live enforcement in the commercial product. |
| Packaging | Implemented and tested | [package.py](package.py) uses 19 allowlisted files, deterministic metadata, no sibling imports in delivered scripts, sample comparisons and temporary extraction. Creator tooling is trusted. Existing archive comparison is unbounded and single-file test harness copying needs attention if tests expand. No buyer ZIP ingestion. |
| Research | Implemented prototype and experimental results | [Gateway](../backend/app/core.py) checks local session credentials, state, YAML policy and capabilities. The supervised child echoes proposals. The backend applies synthetic effects and records a SQLite hash chain. Freeze gates later requests. Termination attempts revocation and cleanup. Recovery reseeds local state. No hardened sandbox, durable session registry or independent verification of restoration. |
| Evaluation | Simulated or experimental | [Benchmarks](../backend/app/benchmark.py) compare scripted availability and state persistence. [AgentDojo](../backend/experiments/baseline.py) selects no defense. The [model adapter](../backend/app/llm_agent.py) has a separate recipient check. No live runs or changes to outcomes. |

Reproduced the shape, line, key collision and credential issues with disposable JSON samples before edits. The research and commercial tracks share concepts, not a runtime. See the [license review](LICENSE_ASSESSMENT.md). Retain the original MIT notice and the approved terms for new work. Python standard library only at audit time. Research dependencies and provider clients stay out of the archive.

## Fresh baseline runs

Windows 11 x64 build 26300 and Ubuntu on WSL2 x86_64. From the repository root, substitute each version separately in `py -3.X -I -B -m unittest discover -s commercial/afterdeny-security-auditor/tests -v`.

| Run | Collected | Passed | Failed | Skipped |
|---|---:|---:|---:|---:|
| Windows CPython 3.12.10 | 55 | 54 | 0 | 1 |
| Windows CPython 3.14.7 | 55 | 54 | 0 | 1 |
| Windows CPython 3.15.2 | 55 | 54 | 0 | 1 |
| Ubuntu WSL2 CPython 3.14.4 | 55 | 53 | 0 | 2 |
| Windows 3.12.10 extracted package | 55 | 54 | 0 | 1 |
| Windows research venv 3.15.2 | 13 | 13 | 0 | 0 |

```powershell
wsl -d Ubuntu --exec python3 -I -B -m unittest discover -s commercial/afterdeny-security-auditor/tests -v
python -I -B commercial/package.py --check
.\backend\.venv\Scripts\python.exe -I -B -m pip check
ruff check --no-cache --output-format concise commercial
ruff check --no-cache backend/app backend/tests backend/experiments --statistics
```

Research command in a disposable PowerShell process from the root

```powershell
Set-Location backend
$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD='1'
$env:PYTHONDONTWRITEBYTECODE='1'
$env:AFTERDENY_ADMIN_KEY=[guid]::NewGuid().ToString()
.\.venv\Scripts\python.exe -B -m pytest -p no:cacheprovider -q tests --tb=short
```

Windows lacks symlink creation privileges. Ubuntu executed the symlink test and skipped Windows junction and device tests. No suite warnings observed. Research pip check passed. No project lint or type-check configuration found. Installed Ruff 0.16.5 reported 18 commercial and 15 research diagnostics including import ordering, collection construction and broad catches. No mypy, Pyright or coverage.py found in the inspected Windows environments. WSL lacks pytest, FastAPI, Pydantic and httpx. Windows research environment lacks pytest-socket, so the optional CI socket switch was not run. No macOS run.

## Priorities

Preserve the fixed evidence boundary. Check scope and budgets before reading, bound parser work, make rejected structures visible, address credential indicators and separate observations from inferences. Keep v1.0 keys where feasible. Test hostile data in temporary directories and validate the two delivery scripts independently. No new runtime dependency, ZIP scanner or change to research logic is justified.
