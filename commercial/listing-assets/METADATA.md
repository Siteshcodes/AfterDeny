# Creator entry sheet

| Field | Value |
|---|---|
| Product | AfterDeny — AI Agent Security Auditor |
| Creator | Sitesh Gupta |
| Version | 1.1.0 |
| Product type | One skill, one-time purchase |
| Price | USD 5.00. Keep the existing one-time price unchanged. |
| Categories in order | Security, Agents & Orchestration, Code Quality & Review |
| Tags | AI agent security, MCP, permissions, prompt injection, secret detection, static analysis, containment, Python |
| Use cases | Predeployment agent review, MCP onboarding, post-denial recovery planning |
| Requires | Python 3.10+ for deterministic checks. Local execution and scoped local file access. |
| Agensi tools | None |
| Needs access to | No third-party services |
| Permissions | Read Files for authorized inputs. Terminal / Shell for local Python. Write Files for host-managed temporary execution if required and explicitly requested new reports only. |
| File scopes | User-selected local audit path, host-managed temporary script location if required, optional approved report destination |
| Network, browser, environment variables | None requested by the scanner. No allowed external hosts. Environment files are local text only. |
| Compatibility note | Python 3.10 is the intended minimum and remains unverified. Local CLI tested on Windows 11 with Python 3.11.16, 3.12.10, 3.14.7 and 3.15.2. Also tested with Python 3.14.4 on Ubuntu via WSL2. Other versions, native Linux and macOS unverified. Claude Code, Codex CLI and Cursor are candidate connector clients. No end-to-end Agensi client verification. Manual checklist if Python is unavailable. |
| Support | Use Agensi support with the version, OS, Python version, exit code and a synthetic reproduction. Keep private reports and credentials out of support requests. |

## Updating the existing listing

1. Use the existing skill's edit page under Creator Studio → Skills. Leave the current one-time price at $5 and keep the tools list empty.
2. The candidate is dist/afterdeny-security-auditor-v1.1.0.zip. Verify its checksum and confirm the version before any authorized upload.
3. Use the release notes in the skill changelog. Check the updated example against DEMO.md, along with compatibility, permissions, support and limitations. Remove unsupported automated suggestions.
4. Submit only when approved by the creator. Review any warnings about detector patterns or output file creation. A local package check cannot predict review results.

See [Agensi update documentation](https://www.agensi.io/docs/updates). The reviewed archive is a local candidate. No change to the live listing is implied.
