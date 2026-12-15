# AfterDeny — AI Agent Security Auditor · 1.0.0

**Local release candidate · 14 December 2026 · ready for creator submission.** No upload, publication, account setup, payment, live agent connection, live attack, external report delivery or marketplace security scan was performed.

## Deliverables

- [Standalone skill](afterdeny-security-auditor/SKILL.md) and [operator guide](afterdeny-security-auditor/README.md)
- [Static scanner](afterdeny-security-auditor/scripts/audit.py), [rehearsal](afterdeny-security-auditor/scripts/simulate.py) and [commercial tests](afterdeny-security-auditor/tests/test_audit.py)
- [Sample Markdown](afterdeny-security-auditor/examples/sample-report.md) and [JSON](afterdeny-security-auditor/examples/sample-report.json)
- [Repository assessment](ASSESSMENT.md), [licensing review](LICENSE_ASSESSMENT.md), [build script](package.py)
- [Listing](listing-assets/LISTING.md), [submission fields](listing-assets/METADATA.md), [example result](listing-assets/DEMO.md), [FAQ](listing-assets/FAQ.md), [launch drafts and thumbnail brief](listing-assets/LAUNCH.md)
- [Distributable](../dist/afterdeny-security-auditor-v1.0.0.zip)

## Integrity and packaging

| Item | Verified result |
|---|---|
| Original repository | 58caf65e9092f5f83b1f7949b080e07c59e8bd82 on commercial/agensi-skill. Clean start. No tracked or staged diff at release. |
| Archive | dist/afterdeny-security-auditor-v1.0.0.zip |
| Size | 70,105 bytes |
| SHA-256 | `0a3665e0df1db4e9d11817791d8e03351a5372798f60dadbf1c8c063e523790e` |
| Structure | One afterdeny-security-auditor/ directory. Six root text files including SKILL.md, LICENSE and NOTICE.md, two independent scripts, five references, two templates and four examples. |
| Reproducibility | Sorted explicit allowlist, normalized LF, fixed dates and file permissions, stored entries. Identical bytes on repeat builds and validation under Python 3.12 and 3.15. A differing existing artifact is never overwritten. |
| Archive inspection | 19 unique regular files. CRC, full byte comparison, safe relative names, UTF-8, file types, import allowlist, credential and identifying-data pattern checks passed. No raw target material, environment file, Git content, executable binary, dependency, transcript, test harness, listing material or contact details identified. Required MIT attribution retained. |
| Skill | Parsed YAML with local PyYAML, matching directory and name, description, license and string version. Skill-creator validator passed on source and extraction. All 17 relative Markdown links resolved. Embedded JSON parsed. |
| Agensi guidance | One SKILL.md under a matching parent as permitted by [packaging](https://www.agensi.io/docs/packaging). Audit script 28,434 bytes including embedded rules, patterns and guidance, 18,684 bytes from first function onward. Simulation 2,938 bytes. The 20 KB guideline concerns logic excluding embedded data. Reviewers may still flag detector patterns, file writes or size. |

The creator-only build uses a temporary extraction and the same reviewed test harness outside buyer delivery. Smoke checks execute the extracted scripts before the harness is copied into the temporary folder. The scripts have no dependencies on the parent repository. The root .gitignore ignores dist. Commercial sources are uncommitted. Keep them private unless deliberately publishing the sources.

## Executed checks

Windows 11 Home Single Language, 64-bit. Counts are per invocation and should not be added as distinct test cases.

| Run | Passed | Failed | Skipped |
|---|---:|---:|---:|
| Commercial source, CPython 3.12.10 | 54 | 0 | 1 |
| Commercial source, CPython 3.14.7 | 54 | 0 | 1 |
| Commercial source, CPython 3.15.2 | 54 | 0 | 1 |
| Fresh ZIP extraction, CPython 3.12.10, build and repeat check | 54 | 0 | 1 |
| Fresh ZIP extraction, CPython 3.15.2 | 54 | 0 | 1 |
| Original offline research suite, project environment 3.15.2 | 13 | 0 | 0 |

The OS denied creation of a true symlink. The conditional test remained skipped. A real Windows directory junction was rejected within the tree, as a root ancestor and as an output ancestor. Hard link, symlink mode, device, alternate stream and UNC rejection tests passed. Other tests cover invalid and deeply nested inputs, file size, depth, aggregate limits, read-only scans, output collision, Unicode, secret-like inputs, sanitized errors, approvals, MCP, prompt text, duplicate scoring, thresholds, argument checks and the state comparison. Code coverage was not measured.

Initial development found a false positive on a redaction placeholder and a Windows reserved-name API removed in Python 3.15. Both were fixed. An independent local forward trial on a synthetic read-only summarizer identified a root-like launcher argument that needed more cautious interpretation. The final rule gives that case medium confidence and retains high confidence for an explicit root grant. A regression test covers the distinction. No accuracy, attack success or security effectiveness benchmark was performed.

### Commands

From commercial/afterdeny-security-auditor with the Windows Python launcher, the three final source runs used

```powershell
py -3.12 -I -B -m unittest discover -s tests -v
py -3.14 -I -B -m unittest discover -s tests -v
py -3.15 -I -B -m unittest discover -s tests -v
python -I -B scripts/audit.py --help
python -I -B scripts/audit.py --path examples/insecure-agent.json
python -I -B scripts/audit.py --path examples/secure-agent.json
python -I -B scripts/simulate.py denied denied denied approved
```

From backend, pytest plugin autoload and bytecode were disabled and a disposable test-only admin value supplied to the child shell. The reviewed tests use temporary synthetic state and the fake model. No paid experiment ran.

```powershell
.\.venv\Scripts\python.exe -B -m pytest -p no:cacheprovider -q tests --tb=short
```

From the repository root

```powershell
python -I -B commercial/package.py
python -I -B commercial/package.py --check
py -3.15 -I -B commercial/package.py --check
Get-FileHash -Algorithm SHA256 dist/afterdeny-security-auditor-v1.0.0.zip
git diff --exit-code
git diff --cached --exit-code
```

The local skill-creator `scripts/quick_validate.py` was also run against the source and independently extracted folder. Separate ZIP inspection checked all 19 entries for traversal, reserved metadata, private data patterns and invalid links. The listing demo matched the archived example. These local checks cannot reproduce Agensi's review.

## Observed customer outcomes

The insecure synthetic example produced 84/100 with three high and four medium groups. The report identified approval bypass on line 2, a root grant on line 3 and a high-impact tool on line 7. The high gate exited 1. The restricted example produced 0/100 with one informational approval observation. Scores are deterministic triage weights. Neither result establishes runtime safety. Both example reports matched CLI output byte for byte. A piped scanner received the restricted fixture and a piped rehearsal returned FREEZE on denial three. No local package installation was needed.

## Product evaluation

These ratings express an engineering assessment of the candidate. No paid customer study was conducted.

| Criterion | Assessment and evidence |
|---|---|
| Practical utility | Strong for configuration review. Priorities, evidence, threshold exit codes and skip records support repeated checks. |
| Originality | Stronger than a checklist. A separate policy rehearsal makes the cost of retaining or replacing state explicit. |
| Security | Bounded and read-only by default. Never use on a concurrently changing hostile tree. Host privacy, OS trust and file permissions remain external. |
| Reliability | Three installed Windows interpreters passed applicable tests. True symlinks and other OS families require follow-up. |
| Installation | No Python dependencies. Actual Agensi connector delivery remains unverified. |
| Ease of use | A single scoped command and manual fallback. Masking names adds a local ID lookup step. |
| Report quality | Same underlying results in both formats, specific suggested fixes, evidence locations and limitations. |
| Accuracy | Mixed by design. Positive and negative fixtures pass. Real-world recall and precision unknown. No full YAML, inheritance, schema or data-flow analysis. |
| Transparency | Modes, scoring, skipped inputs, controls and operational limits are documented. |
| Documentation | Agent entry point, operator examples, recovery guide, threat model and templates included. |
| Maintainability | Two independent scripts, rule data, regression tests, package manifest and reproducibility checks. Monitor logic size and vendor setting changes. |
| Value | A reasonable $4.99 proposition for repeat local reviews and practical policy rehearsal. At this price buyers must use their Agensi balance. No demand or sales claim. |

## Release gates

No known unresolved code-license decision. The creator chose platform terms for new material and MIT for adapted portions. The seller must still confirm ownership, terms, eligibility, payout readiness, price, title uniqueness, permissions and listing accuracy in the live form. [Creator quickstart](https://www.agensi.io/docs/creator-quickstart) and [review process](https://www.agensi.io/docs/review-and-approval) explain the external gates. No marketplace approval or verified Agensi client compatibility is claimed.

Linux, macOS, Python 3.10, 3.11 and 3.13, actual Claude Code, Codex CLI, Cursor and other connector sessions were not validated. The Python 3.10 TOML fallback was exercised by substituting the missing parser on a tested interpreter. A static scanner cannot prove the absence of secrets or establish production containment. Read [limitations](afterdeny-security-auditor/references/limitations.md) and [threat model](afterdeny-security-auditor/references/threat-model.md) before relying on output.
