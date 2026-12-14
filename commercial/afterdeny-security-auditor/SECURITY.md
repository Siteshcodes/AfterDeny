# Safe use and reporting

Use the smallest authorized local snapshot under a non-privileged account. Keep the interpreter, working directory and report destination trusted. The scanner needs no process secrets or outbound access. Reject hosts that would send private inputs externally. See [threat model](references/threat-model.md).

Treat reports as sensitive operational information. Report a problem privately through the marketplace support channel with version, operating system, interpreter, rule ID, exit status and a synthetic reproduction. Omit customer paths, keys, source, transcripts and private reports. Do not reproduce problems against live systems.
