# Creator entry sheet

| Field | Value |
|---|---|
| Product | AfterDeny — AI Agent Security Auditor |
| Creator | Sitesh Gupta |
| Version | 1.0.0 |
| Product type | One skill, one-time purchase |
| Price | USD 4.99. Buyers pay from Agensi balance at this price. |
| Categories in order | Security, Agents & Orchestration, Code Quality & Review |
| Tags | AI agent security, MCP, permissions, prompt injection, secret detection, static analysis, containment, Python |
| Use cases | Predeployment agent review, MCP onboarding, post-denial recovery planning |
| Requires | Python 3.10+ for deterministic checks. Local execution and scoped local file access. |
| Agensi tools | None |
| Needs access to | No third-party services |
| Permissions | Read Files for authorized inputs. Terminal / Shell for local Python. Write Files for host-managed temporary execution if required and explicitly requested new reports only. |
| File scopes | User-selected local audit path, host-managed temporary script location if required, optional approved report destination |
| Network, browser, environment variables | None requested by the scanner. No allowed external hosts. Environment files are local text only. |
| Compatibility note | Local CLI tested on Windows 11 with Python 3.12.10, 3.14.7 and 3.15.2. Other versions, Linux and macOS unverified. Claude Code, Codex CLI and Cursor are candidate connector clients. No end-to-end Agensi client verification. Manual checklist if Python is unavailable. |
| Support | Use Agensi support with the version, OS, Python version, exit code and a synthetic reproduction. Keep private reports and credentials out of support requests. |

## Creator checklist

1. In Dashboard settings enable Creator Mode. Complete the profile and enable a payout method for paid listings. Verify the current terms, rights and creator identity.
2. Open the [submission form](https://www.agensi.io/dashboard/submit). Upload only the versioned ZIP in dist. Verify one detected skill and review any warnings about security patterns or writes. Do not add optional tools.
3. Use LISTING.md for the title, summary, five action bullets, audience, full description, technical details and demo request. Paste the complete DEMO.md output. Use FAQ.md for answers. Review auto-filled text, version, category order, permission declarations and price. Do not put links or internal editorial notes in buyer fields.
4. Use the compatibility note above. Keep untested clients out of any verified selector. If mandatory verification is required, test the relevant client before selecting it. Check title uniqueness and any duplicate warning in the form.
5. Preview on desktop and mobile. Confirm one-time USD 4.99, the balance payment restriction, permissions and limitations. Submit for review manually and check the dashboard and email. Resolve legitimate review findings before resubmitting. Publish announcement drafts only after acceptance.

See [website submission](https://www.agensi.io/docs/submit-on-the-website), [pricing](https://www.agensi.io/docs/pricing-your-skill), [connector](https://www.agensi.io/mcp) and [review](https://www.agensi.io/docs/review-and-approval). Native skill documentation for [Claude Code](https://code.claude.com/docs/en/skills), [Codex](https://developers.openai.com/codex/skills/) and [Cursor](https://cursor.com/docs/context/skills) describes format support, which does not establish execution through this marketplace.
