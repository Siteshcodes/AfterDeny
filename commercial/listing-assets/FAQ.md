# Frequently asked questions

**What does AfterDeny do?**

It reviews local agent settings, MCP configurations and instructions for selected risky patterns, then ranks fixes and proposes responses to future incidents.

**Who should use it?**

Developers, MCP maintainers, automation builders and reviewers who can authorize access to a local snapshot.

**Does it require API keys?**

The scanner needs no keys or paid APIs. Your agent and marketplace connection have separate access requirements.

**Does it send my code to external servers?**

The scripts make no network requests. Your agent may have its own logging or cloud processing. Use a local environment approved for the data and never paste raw source into a remote chat.

**Does it automatically block malicious agents?**

No. It recommends controls and can simulate a policy decision using synthetic inputs. Enforcement needs a separate trusted runtime.

**Which configurations does it support?**

JSON and, with Python 3.11 or newer, TOML have structural checks. YAML, Markdown, MDC, local environment files and TOML on Python 3.10 get pattern checks. Some vendor settings and multiline values may be missed.

**How do I interpret the risk score?**

Higher scores indicate more or stronger reasons to investigate. The 0–100 score uses documented weights and counts each rule once across files. It cannot predict compromise. Review high-severity items, confidence and coverage even when the total is low.

**Can I use it with MCP?**

Yes, for offline review of local server settings and available tool definitions. It does not connect to the servers or invoke the tools.

**Does it guarantee security?**

No. It may miss issues or flag safe examples. Verify the real identities, grants, approvals and isolation separately.

**What happens if Python is unavailable?**

Use the manual workflow in an approved environment. It records observations and gaps without an automated score or a claim that the scripts ran.
