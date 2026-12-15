# AfterDeny — AI Agent Security Auditor

## Summary

Audit agent permissions, MCP tools and instructions locally, then get a redacted Markdown or JSON report with prioritized fixes and containment guidance.

## What it does

- Flag broad file, shell, network and tool permissions.
- Review MCP launch settings, high-impact tools and missing local control evidence.
- Spot possible hardcoded credentials and risky instruction patterns without quoting values.
- Rank fixes with a reproducible score, severity counts and masked file references.
- Rehearse what happens to earlier work after a policy denial.

## Who it’s for

- Agent developers — “Check whether my summarizer can do more than read reports.”
- MCP maintainers — “Review my exported tool definitions before onboarding this server.”
- Automation builders — “Find actions that need an owner’s confirmation.”
- Security reviewers — “Show which earlier changes would survive a session freeze.”

## Full description

A read-only assistant may be configured to launch a shell, reach private files or update a record. A blocked request can also leave earlier changes intact. AfterDeny helps you identify where to narrow access and what to check before allowing work to continue.

### How it works

Give your connected agent an authorized local file or folder and describe the job it should perform. AfterDeny reads selected settings, instructions and exported MCP definitions. It checks for broad grants, disabled isolation, unclear approvals, sensitive values and text that may direct an agent beyond the task. It never starts the servers under review.

Get a readable Markdown review or structured JSON. Each finding separates the observation from its interpretation and includes a classification, rule, a masked file identifier, line numbers where available, a safe description, severity, confidence and a specific fix. The report lists skipped files and explains when to allow, block, freeze or terminate. A separate rehearsal shows how resuming unchanged can preserve both a useful report and a suspect edit.

### Setup and permissions

Connect a compatible agent to Agensi and ask it to load AfterDeny. Allow local reads only for the agreed scope and local execution of the supplied Python scripts. No extra package installation, model key or optional marketplace tool is needed by the scanner. Authorize a new private output file only if you want one. Use an approved local environment for confidential work. Do not paste private source or credentials into chat.

### Why use it again

Run the same checks after a permission change. Use a severity threshold to flag work needing review and compare reports with the same scope. The included examples show an overprivileged setup and a narrower alternative. The score is documented so a reviewer can challenge the priority of a fix.

### Use cases

Review an agent before deployment, check an MCP tool change, or walk through whether a suspended workflow can safely reuse its earlier state.

### Known limitations

Static checks flag evidence for review. They cannot establish effective runtime access, prevent attacks or certify security. JSON has structural checks. TOML has structural checks on Python 3.11 and newer. YAML, Markdown and environment files receive limited text checks. Some results need manual confirmation. Manual review without Python has no scanner score.

## Technical details

Two independent Python scripts use only the standard library. The scanner reads UTF-8 files up to 512 KiB, with a 12 MiB total budget. Structured TOML checks have a separate 64 KiB limit. Unsupported structures and resource limits can produce partial results. It never calls a model, fetches remote data or runs inspected files. Its score groups duplicate rule matches and separates severity from confidence. File identifiers can be matched locally. The rehearsal accepts fixed synthetic event names only.

## Example request

Review my synthetic insecure-agent.json for excessive access before I deploy a report reader. Use Markdown. Show where I should add approval and which actions should be blocked.

## Example output

Use the complete report in DEMO.md as the result field. This line is an editor instruction and should stay out of the listing.
