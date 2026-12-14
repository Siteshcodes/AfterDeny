# Coverage and interpretation

## Inputs

Use one explicitly authorized local path. Directory scans are recursive. An explicit single file uses its basename for the ID. All inputs must be UTF-8, optionally with BOM.

| Input | Checks | Gaps |
|---|---|---|
| JSON | Parsed objects and arrays, MCP definitions, line references for object keys, text checks | Duplicate keys and invalid syntax produce incomplete coverage. No JSONC, JSON5, includes or schema resolution. |
| TOML | Standard parser on Python 3.11+, plus text checks | Structural line numbers unavailable. Python 3.10 uses text only. |
| YAML, YML, Markdown, MDC, .env and .env.* | Single-line text indicators and simple key/value or inline list checks | No grammar validation, anchor expansion, block lists, inheritance, multiline reconstruction or scoped approval inference. Malformed YAML can look like ordinary text. |
| Everything else | Listed as unsupported | No source code analysis, binary scanning, archive expansion or remote content. |

Common recognized keys include `permissions.allow`, `tools`, `allowedTools`, `allowedPaths`, `shell`, `sandbox_mode`, `network_access` and `approval_policy`. Spelling normalization removes punctuation and lowercases keys. Vendor-specific semantics, deny precedence, inherited rules and indirect data flow require manual verification. A report inventories selected categories and risky patterns. It does not enumerate every effective grant.

Secret indicators include sensitive assignment names, selected provider prefixes, private key headers, bearer strings and database user information. Templates, examples and comments may cause false alarms. Encoded, split, renamed or obfuscated values can be missed. Text and prompt checks primarily recognize English patterns. Simple negation checks cannot interpret intent.

## Bounds

- Default subtree exclusions are `.git`, `.hg`, `.svn`, `node_modules`, `.venv`, `venv`, `__pycache__`, `dist`, `build`, `.pytest_cache` and `.mypy_cache`. A directly selected directory is the scope root. Skipped contents receive no analysis. Unsupported descendants and default exclusions are listed but do not alone force exit 3.
- The script considers 3,000 entries in total. A directory exceeding the remaining budget is skipped as a unit. Directory depth 12 is excluded. File size is limited to 512 KiB, combined reads to 12 MiB, text to 30,000 rows and structure traversal to depth 40. Reports retain up to 500 file/rule groups. A cap can omit important findings. Rerun smaller scopes.
- Links, reparse points, multiple hard links, special files, invalid encoding, empty files, structural errors, exceeded bounds or no inspected inputs can yield exit 3. An unsafe root, missing path or write failure gives exit 2. Treat any incomplete result as needing review even if a risk threshold would otherwise pass. A file with partial checks can be listed in both sections.
- Unknown filenames appear as `item#` and a 12-character SHA-256 prefix of the scope-relative path using forward slashes and the local filesystem encoding. Common names may appear verbatim. Use `--file-id` locally to compare a candidate relative name. Preserve spelling and case. IDs are correlation aids, subject to guesses and collisions. Avoid sensitive paths on logged command lines. Never assume the digest anonymizes the project.
