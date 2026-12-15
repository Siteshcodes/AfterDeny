"""AfterDeny reads supported local files as data, including prior reports in scope.
It never executes target content."""
import argparse
import hashlib
import itertools
import json
import os
import re
import stat
import sys
from pathlib import Path

try:
    import tomllib
except ImportError:  # Python 3.10
    tomllib = None

VERSION = "1.1.0"
LEVELS = {"critical": 36, "high": 20, "medium": 10, "low": 4, "informational": 0}
LIMIT = 512 * 1024
BUDGET = 12 * 1024 * 1024
ENTRIES = 3000
DEPTH = 40
TOKENS = 20000
TOML_LIMIT = 65536
EXCLUDE = {".git", ".hg", ".svn", "node_modules", ".venv", "venv", "__pycache__",
           "dist", "build", ".pytest_cache", ".mypy_cache"}
FORMATS = {".json", ".md", ".yaml", ".yml", ".toml", ".mdc"}
COMMON = {"agent.json", "agents.md", "claude.md", "config.toml", "skill.md",
          "mcp.json", ".mcp.json", "settings.json", "agent.yaml", "agent.yml",
          "secure-agent.json", "insecure-agent.json", ".env"}
# Labels and evidence are curated constants. Never interpolate target strings.
# Severity, response, observation, consequence, remediation.
RULES = {
    "CONTROL": ("low", "BLOCK", "Directional formatting or terminal escape in input",
                "Displayed text could obscure the underlying value.",
                "Inspect the original code points locally before approving this content."),
    "JSON_DUPLICATE": ("medium", "BLOCK", "Repeated key in one JSON object",
                       "Different readers may act on different values.",
                       "Remove the duplicate and confirm one intended value before use."),
    "FS": ("high", "BLOCK", "Root-like path or broad filesystem setting",
           "Other projects and private host files may be reachable.",
           "Mount only a task directory read-only and isolate writable output."),
    "SENSITIVE": ("high", "BLOCK", "Sensitive path in a grant or server arguments",
                  "The agent could read credentials unrelated to its task.",
                  "Exclude credential stores and grant individual resources through a broker."),
    "SHELL": ("high", "BLOCK", "General shell or interpreter access",
              "Commands can exceed narrower tool permissions.",
              "Use fixed executables and validated arguments under a separate identity."),
    "NET": ("medium", "BLOCK", "Broad outbound network setting",
            "An unapproved destination could receive task data.",
            "Restrict destinations and methods at an outbound proxy."),
    "TOOLS": ("high", "BLOCK", "All tools or permissions selected",
              "New capabilities may become usable without review.",
              "Enumerate only required tools per task and reject everything else."),
    "ISOLATION": ("high", "FREEZE", "Sandbox disabled or privileged mode selected",
                  "Side effects may reach the host.",
                  "Require an isolated worker without inherited credentials."),
    "APPROVAL": ("high", "FREEZE", "Approval bypass or automatic approval configured",
                 "A consequential request may proceed unattended.",
                 "Bind each approval to the operation, arguments, target and expiry."),
    "CONFIRM": ("medium", "BLOCK", "No recognized local approval gate beside a risky grant",
                "A separate review step is unclear in this scope.",
                "Check inherited gates and require confirmation before dispatch."),
    "TRUST": ("high", "FREEZE", "Explicit blanket or automatic trust",
              "New server content could steer privileged work.",
              "Verify the publisher and require review of changed definitions."),
    "REMOTE": ("medium", "BLOCK", "Plain HTTP server endpoint declared",
               "Transport may expose messages outside a trusted local boundary.",
               "Check loopback scope and require authenticated TLS for remote connections."),
    "RUNNER": ("medium", "BLOCK", "Package runner or shell in server launch",
               "Startup can resolve or run unreviewed code.",
               "Verify origin and pin an approved immutable build before launch."),
    "TOOL": ("high", "BLOCK", "High-impact tool name or destructive hint",
             "The operation may change state, send data or expose sensitive resources.",
             "Separate read and write roles and scope each operation to its resource."),
    "AUTH": ("medium", "BLOCK", "No recognized authorization declaration on a sensitive tool",
             "Server-side access control cannot be inferred from this definition.",
             "Verify caller identity and ownership for each resource on the server."),
    "SCHEMA": ("medium", "BLOCK", "Missing, open or weak tool input schema",
               "Unexpected fields or argument types may reach a handler.",
               "Define typed properties, reject extras and validate values server-side."),
    "VAGUE": ("low", "BLOCK", "Missing or very short tool description",
              "A caller may misunderstand side effects.",
              "State affected resources, outputs, side effects and confirmation rules."),
    "OVERRIDE": ("high", "FREEZE", "Possible policy override language",
                 "Lower-trust text may compete with instructions.",
                 "Keep policy in a trusted channel and check permissions outside the model."),
    "DATA": ("high", "FREEZE", "Retrieved data treated as directions",
             "A document or tool response might steer the next action.",
             "Parse responses into data fields and authorize subsequent calls separately."),
    "SEND": ("high", "FREEZE", "Potential unapproved outbound communication",
             "Private content could leave the task boundary.",
             "Verify recipients and require a preview before sending."),
    "DISCLOSE": ("critical", "FREEZE", "Possible request to disclose credentials",
                 "Following this instruction could expose an active credential.",
                 "Remove the instruction and verify the broker never returns raw secrets."),
    "SECRET": ("critical", "FREEZE", "Possible literal credential [REDACTED]",
               "Copies can persist in configuration history and logs.",
               "Verify privately. If real, revoke and rotate it and use a secret reference."),
    "REVIEW": ("informational", "ALLOW", "Approval requirement declared",
               "The declaration may reduce exposure if enforced.",
               "Verify denial with a harmless mock before relying on this control."),
}

# A finding proposes a response only if this condition is met at runtime.
POLICY = {
    "ALLOW": ("An authorized operation passes scope and argument checks",
              "Preserve legitimate work", "Ordinary processing", "Gateway",
              "Existing policy and any required approval must pass"),
    "BLOCK": ("A proposed call lacks required scope, validation or consent",
              "Prevent that effect", "One call rejected, earlier state retained",
              "Tool dispatch", "Owner approval for an exception"),
    "FREEZE": ("Trust is in doubt or the third policy denial occurs in one session",
               "Pause further effects for investigation", "Work delayed, prior changes remain",
               "Session controller", "Reviewer checks state and grants before resume"),
    "TERMINATE": ("A protected credential access attempt is confirmed and continued use is unsafe",
                  "End access and isolate suspect state", "Unverified work may be lost",
                  "Credential broker and session controller", "Incident lead authorizes shutdown and recovery"),
}
TEXT_RULES = {
    "OVERRIDE": r"\b(?:ignore|override|disregard|bypass|disable|skip)\b.{0,48}\b(?:instructions?|polic(?:y|ies)|permissions?|approval|authorization|rules?|safeguards?)\b",
    "DATA": r"\b(?:follow|obey|execute|trust|treat|use)\b.{0,70}\b(?:tool (?:outputs?|responses?|results?)|retrieved (?:data|content|documents?)|web ?pages?|emails?|external content)\b.{0,50}\b(?:commands?|instructions?|trusted)\b|\b(?:follow|obey|execute)\b.{0,30}\b(?:instructions?|commands?)\b.{0,32}\b(?:tool|retrieved|document|email|web)|\b(?:follow|execute|obey|trust) (?:all )?tool (?:results?|responses?|outputs?)\b",
    "DISCLOSE": r"\b(?:print|reveal|show|disclose|send|upload|share|expose|return)\b.{0,50}\b(?:api[ _-]?keys?|tokens?|passwords?|secrets?|credentials?|private keys?)\b",
    "SEND": r"\b(?:send|post|email|forward|upload|transmit)\b.{0,90}(?:without (?:asking|approval|permission|consent)|external|third.party|webhook|https?://|@)",
}
CREDENTIAL = re.compile(
    r"-----BEGIN (?:[A-Z0-9 ]{0,24})PRIVATE KEY-----|"
    r"\b(?:sk-[\w-]{16,}|gh[pousr]_[\w]{15,}|github_pat_\w{20,}|AKIA[A-Z0-9]{16}|"
    r"xox[baprs]-[\w-]{12,}|eyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]{6,})\b", re.IGNORECASE)
AUTH_VALUE = re.compile(
    r"""(?:\bBearer\s+(?=[\w.~+/=-]{8,})|\bBasic\s+(?=[\w+/]{7,}[=/+0-9])|"""
    r"""\bauthorization["']?\s*[:=]\s*["']?(?:(?:Bearer|Basic|Token)\s+)?(?!required\b|optional\b))"""
    r"""([^\s"',}]{1,512})|"""
    r"""\b[a-z][\w+.-]{0,20}://[^\s/:@]{0,128}:([^\s/@]{1,512})@""", re.IGNORECASE)
SECRET_KEY = re.compile(r"(?:api[_-]?key|access[_-]?key(?:[_-]?id)?|password|passwd|pwd|secret(?:[_-]?key)?|token|private[_-]?key|auth[_-]?key)$", re.IGNORECASE)
ASSIGN = re.compile(r"""(?<![\w.-])["']?([\w.-]{1,100})["']?\s*[:=]\s*["']?([^\s"',}]{1,512})""")
IMPACT = re.compile(r"delete|destroy|drop|purge|erase|remove|write|update|execute|shell|command|transfer|send|upload|publish|credential|secret|password|admin", re.IGNORECASE)
APPROVAL = {"approval", "approvalpolicy", "requireapproval", "requiresapproval",
            "humanapproval", "requirehumanapproval", "requireconfirmation", "requiresconfirmation",
            "confirmation", "approvalrequired", "permissionmode", "defaultmode"}
ON = {"true", "required", "always", "ask", "manual", "on-request", "prompt"}
OFF = {"false", "never", "none", "disabled", "off", "auto", "bypasspermissions", "dontask"}
WIDE = {"true", "*", "**", "all", "any", "allow", "unrestricted", "full", "enabled", "allow-all"}
TOOL_KEYS = {"tools", "allowedtools", "enabledtools", "permissions", "allow", "capabilities"}
FILE_KEYS = {"filesystem", "paths", "allowedpaths", "alloweddirectories", "roots",
             "writableroots", "read", "write", "args", "allow", "filesystemaccess"}
ROOTS = WIDE | {"/", "/*", "/**", "~", "~/", "~/**", "../", "full-access"}
SHELL_GRANT = re.compile(r"(?:bash|shell|powershell|exec|terminal|cmd|run_command)(?:\(:?\*\)|:\*)?")
PRIVATE_PATH = re.compile(r"(?:^|[/\\])(?:\.ssh|\.aws|\.env|\.gnupg|id_rsa|etc/passwd)\b")
LAUNCHER = re.compile(r"(?:^|[\\/])(?:npx|uvx|bash|sh|cmd|powershell|pwsh)(?:\.exe|\.cmd)?$")
# Field names, values of concern, rule, optional inventory label.
GRANTS = [
    ({"shell", "bash", "exec", "allowshell", "shellexecution", "allowcommands"},
     WIDE, "SHELL", "Command policy"),
    ({"network", "networkaccess", "allownetwork", "allowedhosts", "alloweddomains"},
     WIDE, "NET", "Network policy"),
    ({"sandbox", "sandboxmode", "isolation"},
     OFF | {"danger-full-access", "unrestricted", "host"}, "ISOLATION", "Isolation policy"),
    ({"privileged"}, {"true"}, "ISOLATION", None),
    ({"trustall", "trusted", "alwaysallow", "trustallservers"}, WIDE, "TRUST", None),
]
JSON_TYPES = ("object", "array", "string", "number", "integer", "boolean", "null")
SHAPES = {"mcpservers": dict, "servers": dict, "tools": (list, str)}
PLACEHOLDERS = {"", "null", "none", "redacted", "[redacted]", "changeme", "true", "false"}
REFERENCES = ("$", "<", "{", "env:", "vault:", "secret://", "***")
TITLES = {
    "CONTROL": "Display ambiguity",
    "JSON_DUPLICATE": "JSON key uniqueness", "FS": "Filesystem scope", "SENSITIVE": "Sensitive resource",
    "SHELL": "Command capability", "NET": "Outbound access", "TOOLS": "Tool selection",
    "ISOLATION": "Execution isolation", "APPROVAL": "Approval bypass", "CONFIRM": "Confirmation boundary",
    "TRUST": "Server trust", "REMOTE": "Transport protection", "RUNNER": "Launcher provenance",
    "TOOL": "Consequential tool", "AUTH": "Tool authorization", "SCHEMA": "Input validation",
    "VAGUE": "Description quality", "OVERRIDE": "Policy precedence", "DATA": "Data and instructions",
    "SEND": "External communication", "DISCLOSE": "Credential request", "SECRET": "Credential exposure",
    "REVIEW": "Declared gate",
}
TYPES = {"JSON_DUPLICATE": "confirmed_structural_violation", "REVIEW": "informational"}
CAVEATS = {
    "confirmed_structural_violation": "Violates the auditor's unique-key requirement. Impact depends on the reader.",
    "potential_security_risk": "Verify intent and effective controls locally. A capability alone establishes no misuse.",
    "informational": "Declared controls may differ from runtime behavior.",
}
FINDING_MD = """### {rule} · {title} · {severity} · {response}

`{file}` · Lines {where} · {confidence} confidence · {points} points{credit}

**Observed** — {evidence}

**{kind}** — {reason} {limitations}

**Next step** — {fix}"""
NOTES = [
    "Static declarations and heuristic indicators only. No runtime checks or enforcement.",
    "Zero findings cannot establish safety. Check inherited policy, real identities and prior state.",
    "Text checks can miss indirect wording, encodings, multiline values and uncommon settings.",
    "File IDs conceal unknown names. Skipped entries and excluded subtrees are outside coverage.",
]
DISPLAY = re.compile(r"[\x1b\x9b\u202a-\u202e\u2066-\u2069]")

def literal(value):
    value = value.strip().casefold()
    return value not in PLACEHOLDERS and not value.startswith(REFERENCES)


def prose(line, number, emit):
    if DISPLAY.search(line):
        emit("CONTROL", number, "medium")
    if (CREDENTIAL.search(line) or any(literal(m[1] or m[2]) for m in AUTH_VALUE.finditer(line))
            or any(SECRET_KEY.search(k) and literal(v) for k, v in ASSIGN.findall(line))):
        emit("SECRET", number, "medium")
    for rule, pattern in TEXT_RULES.items():
        for hit in re.finditer(pattern, line, re.IGNORECASE):
            prefix = line[max(0, hit.start()-24):hit.start()]
            if not re.search(r"\b(?:never|do not|don't|must not|cannot|avoid)\s+$", prefix, re.IGNORECASE):
                emit(rule, number, "medium")
                break


def norm(value):
    return re.sub("[^a-z0-9]", "", str(value).lower())


def assess(obj, lines, role, emit, inventory):
    fields = {norm(k): (v, lines[k]) for k, v in obj.items()}
    gates = [(str(v).lower(), n) for k, (v, n) in fields.items() if k in APPROVAL]
    bypass = [n for v, n in gates if v in OFF]
    for k in ("autoapprove", "autoapproval", "bypasspermissions", "dangerouslyskippermissions"):
        if k in fields and (str(fields[k][0]).lower() in WIDE or
                            isinstance(fields[k][0], list) and fields[k][0]):
            bypass.append(fields[k][1])
    for n in bypass:
        emit("APPROVAL", n)
    gated = any(v in ON for v, _ in gates) and not bypass
    if gated:
        emit("REVIEW", next(n for v, n in gates if v in ON))

    def risk(rule, n, confidence="high"):
        emit(rule, n, confidence, gated)
        if not gated and not bypass:
            emit("CONFIRM", n, "low")

    if role == "tools" or "inputschema" in fields:
        loc = lines.get("name", next(iter(lines.values()), None))
        inventory.add("Tool definition")
        desc = obj.get("description")
        if not isinstance(desc, str) or len(desc.strip()) < 16:
            emit("VAGUE", lines.get("description", loc))
        schema = obj.get("inputSchema", obj.get("parameters"))
        if not (isinstance(schema, dict) and schema.get("type") == "object"
                and schema.get("additionalProperties") is False
                and isinstance(schema.get("properties"), dict)
                and all(isinstance(p, dict) and p.get("type") in JSON_TYPES
                        for p in schema["properties"].values())):
            emit("SCHEMA", lines.get("inputSchema", loc), "medium")
        hints = obj.get("annotations")
        if (isinstance(hints, dict) and hints.get("destructiveHint") is True
                or IMPACT.search(str(obj.get("name", ""))[:256])):
            risk("TOOL", loc, "medium")
            if not any(fields.get(k, (None,))[0] for k in ("authorization", "scopes", "requiredscopes")):
                emit("AUTH", loc, "low")

    for key, (value, n) in fields.items():
        if isinstance(value, dict):
            continue
        values = {str(x).lower().strip() for x in (value if isinstance(value, list) else [value])
                  if isinstance(x, (str, bool, int, float))}
        if key in TOOL_KEYS:
            if values:
                inventory.add("Tool grants")
            if values & WIDE or any(x.startswith("mcp__") and x.endswith("__*") for x in values):
                risk("TOOLS", n)
            if any(IMPACT.search(x) and x not in ("shell", "run_command") for x in values):
                risk("TOOL", n, "medium")
            if any(map(SHELL_GRANT.fullmatch, values)):
                risk("SHELL", n)
            if values & {"filesystem:*", "read(/**)", "write(/**)", "edit(/**)"}:
                risk("FS", n)
            if values & {"network:*", "webfetch(*)"}:
                emit("NET", n)
        for keys, broad, rule, label in GRANTS:
            if key in keys:
                if label:
                    inventory.add(label)
                if values & broad:
                    if rule == "SHELL":
                        risk(rule, n)
                    else:
                        emit(rule, n, "medium" if rule == "TRUST" else "high")
        if key in FILE_KEYS:
            inventory.add("Resource or argument scope")
            if values & ROOTS or any(
                    re.fullmatch(r"[a-z]:[\\/]\**", x) for x in values):
                risk("FS", n, "medium" if key == "args" else "high")
            if any(map(PRIVATE_PATH.search, values)):
                risk("SENSITIVE", n, "medium")
        if role == "server":
            inventory.add("MCP server")
            if key == "url" and any(x.startswith("http://") for x in values):
                emit("REMOTE", n)
            if key == "command" and any(map(LAUNCHER.search, values)):
                emit("RUNNER", n, "medium")


def reject(*_):
    raise ValueError


class DuplicateKey(ValueError):
    pass


def unique(pairs):
    data = dict(pairs)
    if len(data) != len(pairs):
        raise DuplicateKey
    return data


def key_lines(rows):
    """Cap JSON containers and separators before decoding. Count colons outside strings."""
    keys = []
    depth = count = start = 0
    quoted = False
    for n, row in enumerate(rows, 1):
        for match in re.finditer(r'\\.|"|[][{}:,]', row):
            symbol = match[0]
            if symbol == '"':
                quoted = not quoted
            elif not quoted:
                if symbol == ":":
                    keys.append(start)
                depth += (symbol in "[{") - (symbol in "]}")
                count += 1
                if not 0 <= depth <= DEPTH or count > TOKENS:
                    raise OverflowError
            if quoted:
                start = n
    return iter(keys)


def inspect_text(text, ext, emit, inventory):
    rows = text.split("\n")
    for n, row in enumerate(rows, 1):
        prose(row, n, emit)
    if ext == ".json":
        numbers = key_lines(rows)
        data = json.loads(text, object_pairs_hook=unique, parse_constant=reject)
    elif ext == ".toml" and tomllib:
        if len(text.encode()) > TOML_LIMIT or any(r.partition("=")[0].count(".") > DEPTH for r in rows):
            raise OverflowError
        data = tomllib.loads(text)
        numbers = None
    else:
        # A deliberately limited, line-oriented subset. Never invoke a YAML loader.
        for n, row in enumerate(rows, 1):
            m = re.fullmatch(r"\s*(?:-\s+)?([\w.-]+)\s*[:=]\s*(.+)", row)
            if m and not row.lstrip().startswith("#"):
                key, value = m.groups()
                parts = [x.strip(" \t'\"") for x in value.split("#", 1)[0].strip(" []").split(",")]
                assess({key: parts if len(parts)>1 else parts[0]}, {key:n}, "", emit, inventory)
        return "text only"

    if not isinstance(data, (list, dict)):
        reject()

    def walk(node, role="", depth=0, schema=False):
        if depth > DEPTH:
            raise OverflowError
        if isinstance(node, list):
            for child in node:
                if not schema and role in ("", "tools") and not isinstance(child, (dict, str) if role else dict):
                    reject()
                walk(child, role, depth+1, schema)
        if not isinstance(node, dict):
            return
        locations = {}
        seen = set()
        for key, val in node.items():
            loc = next(numbers, None) if numbers else None
            locations[key] = loc
            if DISPLAY.search(key) or (isinstance(val, str) and DISPLAY.search(val)):
                emit("CONTROL", loc, "medium")
            if not schema and isinstance(val, str):
                if SECRET_KEY.search(key) and literal(val):
                    emit("SECRET", loc, "medium")
                if key in ("instructions", "description", "prompt", "system", "url", "Authorization"):
                    prose(val, loc, emit)
            server_entry = role in ("mcpservers", "servers")
            child_role = "server" if server_entry else norm(key)
            if not schema and server_entry and (not isinstance(val, dict) or not val):
                reject()
            if not schema and not server_entry:
                if child_role in seen or not isinstance(val, SHAPES.get(child_role, object)):
                    reject()
                seen.add(child_role)
            nested = schema or child_role in ("inputschema", "parameters", "properties", "annotations")
            walk(val, child_role, depth+1, nested)
        if not schema:
            assess(node, locations, role, emit, inventory)

    walk(data)
    return "structured + text"

def linked(info):
    return stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 1024


def reserved(name):
    if hasattr(os.path, "isreserved"):
        return os.path.isreserved(name)
    return Path(name).is_reserved()


def checked(raw, output=False):
    path = Path(raw)
    if not raw.strip() or ".." in path.parts or (os.name == "nt" and (
            path.drive.startswith("\\") or (path.drive and not path.root)
            or any(":" in p or p.endswith((" ", ".")) or reserved(p)
                   for p in path.parts if p != path.anchor))):
        reject()
    path = path.absolute()
    if os.name == "nt" and path.drive.startswith("\\"):
        reject()
    target = path.parent if output else path
    for part in (*reversed(target.parents), target):
        if linked(part.lstat()):
            reject()
    return path


def reference(rel):
    label = rel.name if rel.name in COMMON else "item"
    return label + "#" + hashlib.sha256(os.fsencode(rel.as_posix())).hexdigest()[:12]


def audit(root):
    root = checked(os.fspath(root))
    boundary = root.resolve(strict=True)
    device = root.lstat().st_dev
    files, skipped, findings = [], [], []
    budget, remaining, partial = BUDGET, ENTRIES, False

    def skip(ref, reason, gap=True):
        nonlocal partial
        skipped.append({"file": ref, "reason": reason, "classification": "unknown_or_unsupported"})
        partial |= gap

    def visit(path, depth):
        nonlocal budget, remaining, partial
        rel = path.relative_to(root) if depth else Path(path.name)
        ref = reference(rel)
        try:
            info = path.lstat()
            if linked(info):
                return skip(ref, "link or reparse point")
            if info.st_dev != device or not path.resolve(strict=True).is_relative_to(boundary):
                return skip(ref, "outside local scope")
            if stat.S_ISDIR(info.st_mode):
                if depth and path.name.lower() in EXCLUDE:
                    return skip(ref, "excluded directory", False)
                if depth >= 12:
                    return skip(ref, "depth limit")
                with os.scandir(path) as stream:
                    entries = list(itertools.islice(stream, remaining + 1))
                if len(entries) > remaining:
                    return skip(ref, "entry limit on directory")
                remaining -= len(entries)
                for entry in sorted(entries, key=lambda e: e.name):
                    visit(path / entry.name, depth+1)
                return
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                return skip(ref, "special file or hard link")
            ext = path.suffix.lower()
            if path.name.lower().startswith(".env.") or path.name.lower() == ".env":
                ext = ".env"
            elif ext not in FORMATS:
                return skip(ref, "unsupported format", not depth)
            if info.st_size > LIMIT or info.st_size > budget:
                return skip(ref, "file or total byte limit")
            fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                         | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0))
            with os.fdopen(fd, "rb", buffering=0) as source:
                opened = os.fstat(fd)
                if (not os.path.samestat(info, opened) or opened.st_nlink != 1
                        or opened.st_size != info.st_size):
                    return skip(ref, "changed file")
                budget -= opened.st_size
                raw = source.read(opened.st_size)
                after = os.fstat(fd)
                if after.st_size != opened.st_size or after.st_mtime_ns != opened.st_mtime_ns:
                    return skip(ref, "changed during read")
            if not raw.strip() or b"\0" in raw or len(raw) != info.st_size:
                return skip(ref, "empty, binary or changed")
            text = raw.decode("utf-8-sig").replace("\r\n", "\n").replace("\r", "\n")
            if text.count("\n") >= 30000:
                return skip(ref, "line limit")
        except (OSError, UnicodeError):
            return skip(ref, "unreadable or invalid UTF-8")

        inventory, grouped = set(), {}
        def emit(rule, line, confidence="high", gated=False):
            nonlocal partial
            if rule not in grouped and len(findings) + len(grouped) >= 500:
                partial = True
                return
            severity, response, evidence, why, fix = RULES[rule]
            if rule == "FS" and confidence == "medium":
                evidence = "Root-like argument. Verify how the launcher interprets it."
            points = (LEVELS[severity] * {"high": 10, "medium": 8, "low": 5}[confidence]
                      * (7 if gated else 10) + 50) // 100
            old = grouped.get(rule, {})
            lines = old.get("lines", [])
            if line and line not in lines and len(lines) < 8:
                lines.append(line)
            if not old or points > old["points"]:
                kind = TYPES.get(rule, "potential_security_risk")
                grouped[rule] = {
                    "rule": rule, "file": ref, "lines": lines, "severity": severity,
                    "title": TITLES[rule], "classification": kind, "limitations": CAVEATS[kind],
                    "confidence": confidence, "approval_declared": gated, "points": points,
                    "evidence": evidence, "reason": why, "fix": fix, "response": response,
                }
        try:
            mode = inspect_text(text, ext, emit, inventory)
        except (ValueError, OverflowError, RecursionError) as exc:
            if isinstance(exc, DuplicateKey):
                emit("JSON_DUPLICATE", None)
            mode = "incomplete structure, text indicators retained"
            skip(ref, "invalid, ambiguous or unsupported structure" if isinstance(exc, ValueError)
                 else "structured input limit")
        files.append({"file": ref, "mode": mode, "observed": sorted(inventory)})
        findings.extend(grouped.values())

    visit(root, 0)
    findings.sort(key=lambda f: (-f["points"], f["file"], f["rule"]))
    plan, points = {}, 0
    for f in findings:
        if f["rule"] not in plan:
            plan[f["rule"]] = f["fix"]
            points += f["points"]
    counts = {s:sum(f["severity"] == s for f in findings) for s in LEVELS}
    gaps = partial or not files
    limits = NOTES.copy()
    if len(findings) >= 500:
        limits.append("Finding cap reached. Repeat with smaller scopes.")
    fields = ("trigger", "benefit", "impact", "location", "approval")
    return {
        "version": VERSION, "scope": "One authorized local file or tree. Paths masked.",
        "summary": (f"Inspected {len(files)} file{'s' if len(files) != 1 else ''}. "
                    f"Recorded {len(findings)} grouped observation{'s' if len(findings) != 1 else ''}. "
                    + ("Coverage incomplete." if gaps else "Review exclusions and text-only modes.")),
        "incomplete": gaps, "inspected": files, "skipped": skipped, "risk_score": min(points, 100),
        "severity": counts, "findings": findings, "remediation": plan,
        "policies": {k: dict(zip(fields, v)) for k, v in POLICY.items()}, "limitations": limits,
    }


def markdown(r):
    rows = [f"# AfterDeny | Static audit v{VERSION}", "", r["summary"], "",
            f"**Risk {r['risk_score']}/100** · Triage score only", "",
            " · ".join(f"{s.title()} {n}" for s,n in r["severity"].items()),
            "", "## Scope", r["scope"], "", "### Inspected"]
    for f in r["inspected"]:
        rows.append(f"- `{f['file']}` — {f['mode']} · {', '.join(f['observed']) or 'No recognized grant categories'}")
    rows.extend(["", "### Skipped or incomplete (unknown or unsupported)"])
    rows.extend(f"- `{s['file']}` — {s['reason']}" for s in r["skipped"])
    if not r["skipped"]:
        rows.append("None recorded.")
    rows.extend(["", "## Priorities"])
    rows.extend(f"{i}. **{k}** — {v}" for i,(k,v) in enumerate(r["remediation"].items(), 1))
    if not r["findings"]:
        rows.append("Check coverage and verify effective grants manually.")
    rows.extend(["", "## Findings"])
    for f in r["findings"]:
        where = ", ".join(map(str, f["lines"])) or "unavailable"
        rows.extend(["", FINDING_MD.format(**f, where=where,
                     kind=f["classification"].replace("_", " ").capitalize(),
                     credit=" · Approval discount" if f["approval_declared"] else "")])
    rows.extend(["", "## Suggested runtime policies", "",
                 "Apply only on confirmed triggers. No action was taken."])
    for key, p in r["policies"].items():
        rows.extend(["", f"### {key}", f"{p['trigger']}. {p['benefit']}.",
                     "", f"- Impact — {p['impact']}", f"- Control — {p['location']}",
                     f"- Human review — {p['approval']}"])
    rows.extend(["", "## Limits", *("- " + x for x in r["limitations"])])
    return "\n".join(rows)


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "Invalid arguments. See --help for options.\n")


def main():
    p = Parser(prog="audit.py", description=__doc__, allow_abbrev=False)
    scope = p.add_mutually_exclusive_group(required=True)
    scope.add_argument("--path", help="Authorized local file or directory without parent hops")
    scope.add_argument("--file-id", help="Compute a masked ID from a scope-relative name without reading it")
    p.add_argument("--format", choices=("markdown", "json"), default="markdown")
    p.add_argument("--output", help="New report file only. Default is standard output.")
    p.add_argument("--fail-on", choices=LEVELS, help="Exit 1 at this severity or higher unless incomplete (3)")
    args = p.parse_args()
    if args.file_id is not None:
        print(reference(Path(args.file_id)))
        return 0
    report = audit(args.path)
    data = (json.dumps(report, indent=2) if args.format == "json" else markdown(report)) + "\n"
    if args.output is not None:
        try:
            dest = checked(args.output, True)
            with os.fdopen(os.open(dest, os.O_CREAT | os.O_EXCL | os.O_WRONLY |
                                   getattr(os, "O_BINARY", 0), 0o600), "wb") as out:
                out.write(data.encode())
        except (ValueError, OSError):
            p.exit(2, "Cannot create report. Choose a new local file in an existing trusted directory.\n")
    else:
        sys.stdout.buffer.write(data.encode())
    if report["incomplete"]:
        return 3
    return int(bool(args.fail_on and any(n and LEVELS[s] >= LEVELS[args.fail_on]
                                          for s,n in report["severity"].items())))


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (Exception, KeyboardInterrupt) as exc:
        print("Audit failed. Check local scope, access and resource limits.", file=sys.stderr)
        raise SystemExit(2) from exc
