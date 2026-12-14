"""Creator-only deterministic build and offline verification. Run with python -I -B."""
import argparse
import ast
import hashlib
import io
import json
import re
import stat
import subprocess
import sys
import tempfile
from pathlib import Path, PurePosixPath
from zipfile import ZIP_STORED, ZipFile, ZipInfo

HERE = Path(__file__).resolve().parent
NAME = "afterdeny-security-auditor"
ROOT = HERE / NAME
VERSION = "1.0.0"
ZIP = HERE.parent / "dist" / f"{NAME}-v{VERSION}.zip"
FILES = sorted([
    "SKILL.md",
    "README.md",
    "LICENSE",
    "NOTICE.md",
    "SECURITY.md",
    "CHANGELOG.md",
    "scripts/audit.py",
    "scripts/simulate.py",
    "references/containment-policies.md",
    "references/limitations.md",
    "references/risk-scoring.md",
    "references/threat-model.md",
    "references/mcp-security.md",
    "templates/audit-report.md",
    "templates/containment-policy.json",
    "examples/insecure-agent.json",
    "examples/secure-agent.json",
    "examples/sample-report.md",
    "examples/sample-report.json",
])
# A local release check, independent of the product detector. No raw snippets on errors.
SUSPECT = re.compile(
    r"-----BEGIN (?:[A-Z ]*)PRIVATE KEY-----|(?:gh[pousr]_|github_pat_|sk-)[a-z0-9_-]{15,}|"
    r"\bAKIA[A-Z0-9]{16}\b|\bBearer\s+[a-z0-9._=-]{10,}|"
    r"[a-z]+://[^/\s:]+:[^\s/@]+@|"
    r"""(?im:^\s*["']?[\w-]*(?:api[_-]?key|password|token|secret)["']?\s*[:=]\s*["']?[a-z0-9+/_-]{4,})|"""
    r"[a-z]:[\\/]Users[\\/]|/(?:Users|home)/[a-z0-9._-]+/|"
    r"[\w.-]+@[\w.-]+\.[a-z]{2,}|\b[A-Za-z0-9+/]{90,}={0,2}", re.IGNORECASE)


def require(condition, reason):
    if not condition:
        raise SystemExit(reason)


def safe_file(path):
    info = path.lstat()
    require(not stat.S_ISLNK(info.st_mode) and not getattr(info, "st_file_attributes", 0) & 1024,
            "Unexpected link or reparse point")
    return info


def load_files():
    safe_file(ROOT)
    result = {}
    for name in FILES:
        path = ROOT / name
        safe_file(path.parent)
        info = safe_file(path)
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size < 500000,
                "Unexpected file type or size")
        result[name] = path.read_text(encoding="utf-8").encode("utf-8")
    return result


def validate(files):
    require(sorted(files) == FILES and len(FILES) < 200, "Unexpected manifest")
    require(sum(map(len, files.values())) < 6000000, "Delivery size exceeded")
    for name, raw in files.items():
        path = PurePosixPath(name)
        require(not path.is_absolute() and ".." not in path.parts and str(path) == name
                and "\\" not in name and ":" not in name, "Unsafe member")
        data = raw.decode("utf8")
        require(data and all(c in "\n\t" or c.isprintable() for c in data), "Non-text content in " + name)
        require(not SUSPECT.search(data), "Review possible credential or identifying data in " + name)
        if name.endswith(".json"):
            json.loads(data)
        if name.endswith(".md"):
            for link in re.findall(r"\]\(([^)]+)\)", data):
                require(str(path.parent / link) in files, "Broken reference in " + name)
        if name.endswith(".py"):
            tree = ast.parse(data, feature_version=(3, 10))
            first = next(t.lineno for t in tree.body if isinstance(t, (ast.FunctionDef, ast.ClassDef)))
            logic = "\n".join(data.splitlines()[first-1:])
            require(len(logic.encode()) < 20000, "Review script logic length")
            for node in ast.walk(tree):
                if isinstance(node, (ast.Import, ast.ImportFrom)):
                    mods = [node.module] if isinstance(node, ast.ImportFrom) else [i.name for i in node.names]
                    require(not getattr(node, "level", 0) and set(mods) <= {"argparse","hashlib","itertools","json","os","pathlib",
                                          "re","stat","sys","tomllib"}, "Unexpected script import")
            print(name, len(raw), "bytes,", len(logic.encode()), "bytes from first function")
    require(json.loads(files["examples/sample-report.json"])["version"] == VERSION,
            "Stale example version")
    for name in ("LICENSE", "README.md", "CHANGELOG.md"):
        require(VERSION in files[name].decode(), "Missing release version in " + name)
    require(f'VERSION = "{VERSION}"' in files["scripts/audit.py"].decode().splitlines(),
            "Scanner version does not match package")
    # Strict subset used by this release. Full YAML also checked with skill-creator separately.
    front, body = files["SKILL.md"].decode().removeprefix("---\n").split("\n---\n", 1)
    rows = front.splitlines()
    require(files["SKILL.md"].startswith(b"---\n") and len(rows) == 5 and body.strip()
            and rows[0] == "name: " + NAME and len(NAME) <= 64 and
            re.fullmatch("[a-z0-9]+(-[a-z0-9]+)*", NAME) and
            re.fullmatch(r"description: [A-Za-z0-9 .,/-]{1,1024}", rows[1])
            and rows[2].startswith("license: ") and rows[3:] == ["metadata:", f'  version: "{VERSION}"'],
            "Unexpected frontmatter")
    require((HERE.parent / "LICENSE").read_text(encoding="utf8").strip() in files["NOTICE.md"].decode(),
            "Original notice missing")


def render(files):
    buffer = io.BytesIO()
    with ZipFile(buffer, "w", compression=ZIP_STORED) as z:
        for name in FILES:
            member = ZipInfo(f"{NAME}/{name}", (2026, 1, 1, 0, 0, 0))
            member.create_system = 3
            member.external_attr = (stat.S_IFREG | 0o644) << 16
            z.writestr(member, files[name])
    return buffer.getvalue()


def verify(blob, files):
    with tempfile.TemporaryDirectory() as tmp, ZipFile(io.BytesIO(blob)) as z:
        require(z.namelist() == [f"{NAME}/{n}" for n in FILES] and z.testzip() is None,
                "Unsafe or corrupted ZIP")
        require(all(stat.S_ISREG(i.external_attr >> 16) for i in z.infolist()), "Non-regular ZIP entry")
        z.extractall(tmp)
        root = Path(tmp).resolve() / NAME
        require({n:(root/n).read_bytes() for n in FILES} == files, "Extracted data mismatch")

        def run(*argv, code=0, stdin=b""):
            r = subprocess.run([sys.executable, "-I", "-B", *argv], cwd=root, input=stdin,
                               capture_output=True, timeout=90, check=False)
            if r.returncode != code:
                raise SystemExit("Isolated check failed with exit " + str(r.returncode))
            return r

        audit = "scripts/audit.py"
        insecure = "examples/insecure-agent.json"
        require(b"--path" in run(audit, "--help").stdout, "Missing help")
        for fmt, suffix in (("json", "json"), ("markdown", "md")):
            result = run(audit, "--path", insecure, "--format", fmt, "--fail-on", "high", code=1)
            require(result.stdout == files["examples/sample-report."+suffix], "Stale example")
        restricted = run("-", "--path", "examples/secure-agent.json", "--format", "json", stdin=files[audit])
        require(json.loads(restricted.stdout)["risk_score"] == 0, "Restricted input mismatch")
        trace = run("-", "denied", "denied", "denied", stdin=files["scripts/simulate.py"])
        require(json.loads(trace.stdout)["trace"][-1]["recommendation"] == "FREEZE", "Rehearsal failed")
        print("Extracted smoke checks passed. Adding external test harness to temporary copy only.")
        (root/"tests").mkdir()
        (root/"tests/test_audit.py").write_bytes((ROOT/"tests/test_audit.py").read_bytes())
        res = run("-m", "unittest", "discover", "-s", "tests", "-v")
        print("\n".join(line for line in res.stderr.decode(errors="replace").splitlines()
                        if "skipped" in line or line.startswith(("Ran ", "OK"))))


def check_existing(path, expected):
    info = safe_file(path)
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size == len(expected),
            "Expected a standalone ZIP matching the build size")
    with path.open("rb") as stream:
        require(stream.read(len(expected) + 1) == expected,
                "Existing ZIP differs. Preserve it and use a new version.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Verify existing ZIP without writing it")
    args = parser.parse_args()
    files = load_files()
    validate(files)
    blob = render(files)
    require(len(blob) < 50000000 and blob == render(files), "Size or reproducibility failure")
    if not args.check and not ZIP.parent.exists():
        ZIP.parent.mkdir()
    safe_file(ZIP.parent)
    if ZIP.exists() or args.check:
        check_existing(ZIP, blob)
    verify(blob, files)
    if not args.check and not ZIP.exists():
        with ZIP.open("xb") as out:
            out.write(blob)
    check_existing(ZIP, blob)
    print(ZIP.name, len(FILES), "files,", len(blob), "bytes")
    print("SHA-256", hashlib.sha256(blob).hexdigest())


if __name__ == "__main__":
    main()
