# Reading the score

Use the score for ordering follow-up within a consistent scope. It is a deterministic triage index, unrelated to marketplace review scores or probabilities. It has no population calibration.

1. Assign impact and privilege through the rule table. Critical (36) covers potential credential literals or disclosure. High (20) covers broad capabilities, sensitive paths, trust bypass, weak isolation and instruction-boundary risks. Medium (10) covers broad networking, runner or transport exposure, duplicate JSON keys and unclear control evidence. Low (4) covers vague descriptions and display controls. Informational (0) records a declared approval control.
2. Multiply by evidence confidence. Explicit matches generally receive high (1.0). Ambiguous text, secret patterns and inferred tool impact receive medium (0.8). Missing local authorization or consent evidence receives low (0.5). Confidence describes the indicator, independently of severity or actual exploitability.
3. Multiply by 0.7 for FS, SENSITIVE, TOOLS, SHELL and TOOL when a recognized approval is declared in the same parsed object with no recognized bypass. This is limited mitigation credit. Text-only modes do not infer relationships across lines. No control receives independent runtime verification.
4. Round half up to whole points. Group by rule and file, retaining the highest weight and up to eight distinct line references. Lines can include lower-weight occurrences. Severity counts use these groups. Across files only the highest contribution per rule enters the sum, capped at 100. Repeated copies cannot raise the index. Remediation follows descending weight with deterministic tie breaking.

Example — an unrestricted shell alone gives 20 plus 5 for an uncertain confirmation boundary. Adding an explicit same-object requirement gives 14 plus a zero-point review item. A high severity threshold still fires. A possible secret contributes 29. Zero points cannot certify safety. Incomplete audits can underestimate exposure, and duplicate grouping can hide the scale of a widespread issue.

## Classification is independent of score

| JSON classification | Meaning | Example |
|---|---|---|
| `confirmed_structural_violation` | Demonstrated failure of the auditor's unique-key contract. No conclusion about malicious intent. | JSON_DUPLICATE, 10 points and incomplete coverage |
| `potential_security_risk` | Check effective access, business need and independent controls. | SHELL, NET, SECRET or CONTROL |
| `informational` | A useful declaration without independent assurance. | REVIEW |
| `unknown_or_unsupported` | A skipped or partially understood artifact. Inspect the reason in the skipped list. | Invalid structure, excluded path or resource limit |

The report retains the original rule, file, lines, severity, confidence, approval_declared, points, evidence, reason, fix and response fields. Findings add title, classification and limitations. Read approval_declared as whether this finding received mitigation credit. A REVIEW observation itself receives no discount. Use rule IDs for automation. New rules may affect totals compared with earlier versions. Skips do not add points. Review the incomplete flag separately.
