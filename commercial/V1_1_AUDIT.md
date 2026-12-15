# AfterDeny 1.1.0 independent release verification

**CONDITIONAL GO** for the documented local static review and synthetic rehearsal. Use the corrected candidate below on a trusted, stable snapshot. Describe Python 3.10 as an unverified minimum. Confirm the intended agent can run the unchanged scripts locally and respect data boundaries before promising that workflow. No upload, publication, price change or remote Git operation occurred.

## Provenance and reproducibility

| Artifact | Source | Size | SHA-256 |
|---|---|---:|---|
| [Corrected candidate](../dist/afterdeny-security-auditor-v1.1.0.zip) | `a23a525` | 85,826 bytes | `9dd66a2c255921144797fb31cd6e71b73bf3ab6f7cd2e9976ba1f403dbffe26c` |
| [Original candidate](../dist/0fbf578/afterdeny-security-auditor-v1.1.0.zip) | `0fbf578` | 85,500 bytes | `1f8dda07d768efe4895a1e2e086a6bec17d961f2470b6d854d1fe29989ecf11b` |

- The original report's 24 commit IDs, order, subjects and path sets matched the linear range from `c2dd0dd408a7e5468847a7839ac0d6c6ab47b854` (exclusive) to `0fbf578cbb1abee941c5982069a2e044cfec5013` (inclusive). The cumulative change was 18 paths, 969 insertions and 189 deletions. Reviewed the scanner, builder, test and documentation changes, including unchanged code at the relevant trust boundaries.
- The original commits were on `commercial/agensi-skill`. At inspection `commercial/v1.1-security-hardening` pointed at `58caf65`, the same commit as local main. It lacked all six v1.0 commits and the 24 v1.1 commits. A local fast-forward brought it to `0fbf578` without a merge commit. The corrections live on the hardening branch. The original branch remains at the reviewed starting point.
- No commit in the commercial ancestry changed a tracked path outside commercial/. The backend tree ID on main, the v1.0 baseline and the reviewed branch is `7612d7cb1ef1aa632a064c8c8ccc8602400366ae`. Live AgentDojo and model experiments were outside this review.
- In separate fresh directories, materialized the committed commercial files and repository license directly from Git blobs and ran `python -I -B commercial/package.py`. The original build reproduced the exact input ZIP. The corrected build matched independent package checks. Only the README, two reference documents and scanner help changed in the ZIP. An AST comparison excluding the module docstring found identical Python logic. Both artifacts are local candidates for the same unpublished update. Use only the corrected hash for review.

## Findings and corrections

| Commit | Finding and verification |
|---|---|
| `afd5a12` | The CLI help incorrectly excluded report contents. The bundled JSON report was read as structured input. Corrected the help. Keep old reports outside the selected scope. |
| `6fbe508` | Empty server definitions and invalid containers produce incomplete coverage. A numeric command or Boolean URL can still receive zero findings and a complete flag. Documented these tested cases. Validate field types separately. |
| `47e80f8` | The threat model placed depth checks after parsing. Three regression tests confirmed the JSON preflight and TOML input guards before decoding. The shared traversal checks still run afterward. |
| `a23a525` | An additional managed Windows interpreter was available outside the launcher list. Updated tested versions and identified the unverified minimum in the README and creator notes. |

No release-blocking security regression was identified in the stated scope. The independent review included these residual risks.

- **Filesystem and privacy.** Regular-file checks and exclusive report creation do not establish an atomic snapshot. Avoid concurrent writers, untrusted output ancestors, aliases, remote filesystems and privileged accounts. Include hidden environment files in the authorization decision. File IDs may be guessable.
- **Coverage.** Malformed JSON, duplicate keys, invalid MCP containers, invalid UTF-8, excessive depth and oversized files produced exit 3 with an incomplete summary and a reason. That status overrode a matching high threshold. A standalone unsupported ZIP produced exit 3. A skipped unsupported sibling alongside an inspected file could leave exit 0. Broken YAML was marked text only. A vendor-specific JSON object can parse successfully with no understood grants. Review the mode, skips and effective permissions even at score zero.
- **Sensitive data.** Reviewed 14 pattern hits across the original changes. They were synthetic fixtures, examples, labels or identifiers. The independent archive scan flagged the fixed title for the SECRET rule. No live credential was identified. Synthetic headers, URL passwords, values, terminal controls and hostile markup stayed out of rendered reports and error output. Pattern detection remains fallible.
- **Operations.** The scanner refused parent hops, blank destinations and overwrites in isolated checks. The buyer scripts use standard-library imports. No target execution, server launch, outbound request, automatic remediation or runtime containment was observed. Host behavior and full CPU or memory isolation remain outside these guarantees.

## Independent test runs

The source suite ran against the original candidate. The corrected ZIP was checked with the same test harness after extraction on each interpreter. Counts are per run. A pass on another platform does not erase a skip.

| Executable version from `-VV` | Platform | Original source passed / failed / skipped | Corrected ZIP passed / failed / skipped |
|---|---|---|---|
| CPython 3.11.16 | Windows 11 x64 | 96 / 0 / 3 | 96 / 0 / 3 |
| CPython 3.12.10 | Windows 11 x64 | 96 / 0 / 3 | 96 / 0 / 3 |
| CPython 3.14.7 | Windows 11 x64 | 96 / 0 / 3 | 96 / 0 / 3 |
| CPython 3.15.2 | Windows 11 x64 | 96 / 0 / 3 | 96 / 0 / 3 |
| CPython 3.14.4 | Ubuntu WSL2 x86-64 | 97 / 0 / 2 | 97 / 0 / 2 |

Windows lacked symlink creation privileges for the directory, explicit root and output cases. Ubuntu passed them and skipped Windows-only junction and device cases. The union of successful test names covered 99 distinct cases. Creator checks passed 9/9 on Windows 3.12.10 and Ubuntu 3.14.4. The original package also passed extraction checks on Windows 3.12.10 and 3.15.2 and Ubuntu 3.14.4.

Both `py -3.15 -VV` and the backend environment reported `Python 3.15.2 (tags/v3.15.2:5e58eaa, Oct 25 2026, 17:27:03) [MSC v.1951 64 bit (AMD64)]`. The runtime identifies itself as a final build. Its date agrees with the [Python release record](https://www.python.org/downloads/release/python-3152/). The version check does not authenticate the executable. The Windows launcher, offline managed interpreter inventory and Ubuntu executable lookup found no Python 3.10. The 3.10 grammar check and simulated missing-tomllib test cannot establish runtime compatibility. Native Linux, macOS and Python 3.13 were not exercised.

Use `py -3.12`, `py -3.14`, `py -3.15`, the executable resolved by `uv python find --offline --no-python-downloads 3.11`, or `wsl -d Ubuntu --exec python3` in place of `python` for the corresponding run.

```text
python -VV
python -I -B -m unittest discover -s commercial/afterdeny-security-auditor/tests -v
python -I -B commercial/package.py --check
python -I -B -m unittest discover -s commercial/tests -v
```

The research command in the baseline section below passed 13/13 on Windows 3.15.2. Backend pip check and commercial Ruff passed. Research Ruff still returned 15 pre-existing diagnostics. No research code was edited.

## Delivery checks

Both ZIPs were separately extracted for black-box checks on Windows 3.12.10. All six README commands, three SKILL.md commands with a temporary example scope and the containment reference command behaved as documented. The example scores were 84 and 0, the high gate returned 1 and the third denial produced FREEZE. Both scripts worked alone in temporary directories and via standard input.

Verified one SKILL.md matching its parent, 19 regular files, 19 working local Markdown references, CRCs, safe paths, UTF-8, JSON, parsed YAML frontmatter and version 1.1.0. The repository MIT notice is included verbatim and the commercial grant body is unchanged. The [Agent Skills specification](https://agentskills.io/specification), [Agensi packaging guide](https://www.agensi.io/docs/packaging), [buyer terms](https://www.agensi.io/terms) and [update rules](https://www.agensi.io/docs/updates) informed the review. No claim of legal clearance or marketplace approval is made.

The corrected scanner is 33,268 bytes including data. The creator check measures 19,723 bytes starting at the first function. This estimate omits imports and setup. Agensi excludes embedded data from its 20 KB logic guideline. The marketplace's own calculation and security review remain unverified. Confirm version 1.1.0 in the form because the skill stores its version under metadata. No connector delivery, live account state, price or buyer workflow was independently tested.

---

# Original v1.1 engineering audit at 0fbf578

The measurements below describe the original candidate. The independent review above supersedes its branch, runtime and distribution details.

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

## v1.1.0 disposition

**Locally validated candidate for creator review.** No critical blocker was found for this bounded offline use case. The original research tree is unchanged. The live marketplace, permissions, checkout, delivery integration and buyer client behavior were not tested or modified. Earlier v1.0 documents preserve their original context. The current creator notes retain the user-reported $5 price.

### Changes and evidence

| Area | Original failure or limit | v1.1 response | Verification and remaining boundary |
|---|---|---|---|
| [Scope and reads](afterdeny-security-auditor/scripts/audit.py) | Path checks were split between CLI and traversal. A growth probe could read beyond a budget. | Check user scope on direct audits too. After checking links, compare resolved root and candidate as paths, require the same device, check opened identity, size and link count, reserve bytes and read unbuffered. Verify size and modification time again. | Mocked opens confirm exclusion. Real files exercise growth, hard links, junctions and symlinks. Metadata checks are not atomic. Use stable private snapshots. |
| Structural parsing | Decoder work preceded depth checks. Split key lines were misattributed. Normalization could erase controls. | Bound JSON syntax and count key lines in one pass. Limit TOML inputs. Reject unsupported roots, ambiguous fields and invalid MCP collections. Check schema type names. Continue with later files and mark gaps. | Patched decoders prove rejection before loads. Tests include long structures, split keys, malformed inputs and valid multi-server exports. This is a supported subset. |
| Credentials | URL passwords, header variants and mask casing were handled inconsistently. | Share literal filtering across header and URL candidates. Inspect selected decoded MCP fields. Distinguish ordinary authentication prose. Preserve constant evidence and masked file IDs. | Synthetic fixtures test both formats, CLI errors, multiline key data, templates and long values. No recall guarantee or key validation. |
| Classification and scoring | One finding model blended observed evidence and possible impact. | Retain legacy keys, add title, classification and limitations. Duplicate JSON keys violate a documented local contract. Capabilities remain potential risks, declarations informational and skips unknown. Each rule contributes once using its highest weighted group. | Group, threshold, scope and byte-level example tests passed. Scores still depend on scope. No population calibration. |
| Reports and terminal | No display-control signal. Empty output option redirected to console. | Flag selected controls, never include target snippets and refuse blank output. Use trusted templates and exclusive output creation. | Tested hostile markup, HTML, links, controls, command argument failures, existing destinations and symlink outputs. Host telemetry and shell history remain external. |
| Test coverage | 55 product tests and no separate creator suite | 99 product tests and 9 package tests. Product breakdown is 41 file/CLI, 40 scanner, 14 redaction and 4 rehearsal cases. | Security cases span path escape, identity, limits, attempted execution, inert YAML tags, credentials, hostile display strings and structured input failures. Subtests are not counted separately. |
| Documentation | No explicit contract for structural violations or unknown results | [Operating guide](afterdeny-security-auditor/README.md), [agent workflow](afterdeny-security-auditor/SKILL.md), [threat model](afterdeny-security-auditor/references/threat-model.md), [limits](afterdeny-security-auditor/references/limitations.md), [score](afterdeny-security-auditor/references/risk-scoring.md) and [changes](afterdeny-security-auditor/CHANGELOG.md) now describe these boundaries. | Check local links, YAML frontmatter and buyer-visible version consistency. |
| Packaging | Existing ZIP comparison was unbounded. Script and metadata versions could diverge. | Type, link and size checks precede bounded comparison. Validate release fields, imports, explicit member names, notices and extracted behavior. | [Creator tests](tests/test_package.py) include altered versions, relative imports and synthetic credential rejection. Only the trusted build process extracts its generated bytes. |

### Validation of the final code and package

These are fresh run counts after preparing 1.1.0. Repeated platform and extraction runs exercise overlapping tests. All commands start at repository root. WSL here means Ubuntu 3.14.4 on WSL2 Linux x86_64. Each Windows run uses the corresponding CPython patch version recorded above.

| Environment and suite | Run | Passed | Failed | Skipped | Command |
|---|---:|---:|---:|---:|---|
| Windows 3.12 product | 99 | 96 | 0 | 3 | `py -3.12 -I -B -m unittest discover -s commercial/afterdeny-security-auditor/tests -v` |
| Windows 3.14 product | 99 | 96 | 0 | 3 | `py -3.14 -I -B -m unittest discover -s commercial/afterdeny-security-auditor/tests -v` |
| Windows 3.15 product | 99 | 96 | 0 | 3 | `py -3.15 -I -B -m unittest discover -s commercial/afterdeny-security-auditor/tests -v` |
| Ubuntu WSL product | 99 | 97 | 0 | 2 | `wsl -d Ubuntu --exec python3 -I -B -m unittest discover -s commercial/afterdeny-security-auditor/tests -v` |
| Windows 3.12 creator | 9 | 9 | 0 | 0 | `python -I -B -m unittest discover -s commercial/tests -v` |
| Ubuntu WSL creator | 9 | 9 | 0 | 0 | `wsl -d Ubuntu --exec python3 -I -B -m unittest discover -s commercial/tests -v` |
| Windows 3.12 build | 99 | 96 | 0 | 3 | `python -I -B commercial/package.py` |
| Windows 3.12 extraction | 99 | 96 | 0 | 3 | `python -I -B commercial/package.py --check` |
| Windows 3.15 extraction | 99 | 96 | 0 | 3 | `py -3.15 -I -B commercial/package.py --check` |
| Ubuntu WSL extraction | 99 | 97 | 0 | 2 | `wsl -d Ubuntu --exec python3 -I -B commercial/package.py --check` |
| Windows 3.15 research | 13 | 13 | 0 | 0 | Same disposable PowerShell command listed in Fresh baseline runs |

Windows skipped real directory symlink, explicit link root and output symlink creation due to missing privileges. The WSL runs passed all three and skipped the two Windows-only tests covering junctions and device paths. No test failures remain. A second independent extraction verified all 19 local Markdown links, the matching YAML name and version, original license, Markdown output file, JSON severity gate, restricted fixture and synthetic third-denial FREEZE. The insecure and restricted fixtures still score 84 and 0 respectively.

- `ruff check --no-cache commercial` passed. The separate research lint command still reports the same 15 diagnostics. No repository type-check setup or installed mypy or Pyright was found. Windows backend pip check passed.
- CPython 3.12 standard-library trace reported 444 of 485 lines in audit.py and 49 of 56 in simulate.py during the 99-case Windows run. These are in-process trace counts only. Child CLI processes, other platforms and branches are outside that measurement. No dedicated coverage dependency was installed. Reproduce with `python -I -B -m trace --count --missing --summary --ignore-dir <Python-base-prefix> --coverdir <temporary-directory> --module unittest discover -s commercial/afterdeny-security-auditor/tests`.
- The first new canonical check rejected Windows short directory aliases. Normalizing both sides fixed this and two regression cases cover it. Broad header detection also flagged ordinary authentication prose. Tighter scheme checks fixed the observed cases. The creator screen initially rejected a JSON variable assignment as credential-like. The parser variable was clarified without weakening the check. A stale draft price was caught and corrected locally. No remote transaction occurred.

### Distribution

The [original v1.1.0 archive](../dist/0fbf578/afterdeny-security-auditor-v1.1.0.zip) contains 85,500 bytes. SHA-256 is `1f8dda07d768efe4895a1e2e086a6bec17d961f2470b6d854d1fe29989ecf11b`. The v1.0 artifact remains separate. A single matching parent contains 19 regular text files, including the [MIT notice](afterdeny-security-auditor/NOTICE.md) and [commercial license](afterdeny-security-auditor/LICENSE). Only the license version heading changed. No third-party runtime was added. The standard library is supplied by the host. The [manifest](package.py) excludes tests, listing drafts, research data, credentials, environments and binaries.

The scanner totals 33,236 bytes with embedded data. The build's existing approximation counts 19,723 bytes from the first function onward. The simulator totals 2,938 bytes. The [Agensi guideline](https://www.agensi.io/docs/packaging) excludes embedded data. This local check cannot establish marketplace acceptance. See [update notes](listing-assets/METADATA.md). Use isolated local Python and explicitly authorized snapshots only.

### Prioritized residual risk

1. **Critical release blockers** — none identified for the declared local snapshot contract. Do not use the candidate as runtime enforcement or proof of secure configuration.
2. **High** — concurrent filesystem changes, virtual filesystems, mapped shares and same-device aliases can defeat assumptions. Use private read-only snapshots, least privilege and trusted output directories. A cloud host may independently record inputs. Avoid environments unable to meet data policy.
3. **Medium** — heuristic false positives and misses, limited schema and Unicode interpretation, decoder CPU costs, incomplete inherited controls, untested macOS, native Linux, Python 3.10, 3.11 and 3.13 and unverified connector execution. Keep parser budgets under review.
4. **Low** — research lint debt, masked path correlation overhead, rule table maintenance and little room under the current per-script logic estimate.
5. **Deliberate exclusions** — no archive ingestion, dynamic evaluation, full YAML loader, real gateway enforcement, verified recovery, dependency installation, lockfile or drift command.
