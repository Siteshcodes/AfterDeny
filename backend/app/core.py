import hashlib, json, secrets, shutil, sqlite3, subprocess, sys, threading, time, uuid
from datetime import datetime, timezone
from pathlib import Path
from .policy import TOOLS, load

BASE = Path(__file__).resolve().parents[1]
now = lambda: datetime.now(timezone.utc).isoformat()
digest = lambda s: hashlib.sha256(s.encode()).hexdigest()
TRANSITIONS = {"CREATED": {"RUNNING", "FAILED"}, "RUNNING": {"FROZEN", "TERMINATED", "COMPLETED", "FAILED"},
               "FROZEN": {"RUNNING", "TERMINATED"}, "TERMINATED": set(), "COMPLETED": set(), "FAILED": {"TERMINATED"}}

class Audit:
    def __init__(self, path):
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.execute("CREATE TABLE IF NOT EXISTS events(n INTEGER PRIMARY KEY, body TEXT, prev TEXT, hash TEXT)")
        self.lock = threading.Lock()

    def add(self, **e):
        with self.lock, self.db:
            row = self.db.execute("SELECT hash FROM events ORDER BY n DESC LIMIT 1").fetchone()
            prev = row[0] if row else "0" * 64
            body = json.dumps({"event_id": str(uuid.uuid4()), "timestamp": now(), **e}, sort_keys=True)
            self.db.execute("INSERT INTO events(body,prev,hash) VALUES(?,?,?)", (body, prev, digest(prev + body)))

    def events(self, after=0):
        with self.lock:
            rows = self.db.execute("SELECT * FROM events WHERE n>? ORDER BY n", (after,)).fetchall()
        return [{"seq": n, **json.loads(b), "previous_hash": p, "hash": h} for n, b, p, h in rows]

    def verify(self):
        with self.lock:
            rows = self.db.execute("SELECT body,prev,hash FROM events ORDER BY n").fetchall()
        last = "0" * 64
        for body, prev, h in rows:
            if prev != last or digest(prev + body) != h:
                return False
            last = h
        return True

class Session:
    def __init__(self, agent_id, root, capabilities, ttl):
        self.id, self.agent_id = uuid.uuid4().hex, agent_id
        self.state, self.blocked, self.calls = "CREATED", 0, 0
        self.capabilities = set(capabilities)
        self.token = secrets.token_urlsafe(32)
        self.token_hash, self.expires, self.revoked = digest(self.token), time.time() + ttl, False
        self.workspace = root / self.id
        self.workspace.mkdir(parents=True)
        (self.workspace / "employees.json").write_text(json.dumps({"1": {"name": "Synthetic Sam", "department": "QA"}}))
        (self.workspace / "public.txt").write_text("synthetic public notice")
        self.worker = subprocess.Popen([sys.executable, "-u", str(BASE / "app" / "worker.py")],
                                       stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        self.move("RUNNING")

    def move(self, to):
        if to not in TRANSITIONS[self.state]:
            raise ValueError(f"invalid transition {self.state} -> {to}")
        self.state = to

    def view(self):
        return {"agent_id": self.agent_id, "session_id": self.id, "state": self.state, "calls": self.calls,
                "violations": self.blocked, "capabilities": sorted(self.capabilities),
                "credential_revoked": self.revoked}

def run_tool(s, tool, args):
    db = s.workspace / "employees.json"
    records = json.loads(db.read_text())
    if tool == "read_report":
        return records
    if tool == "generate_report":
        (s.workspace / "report.txt").write_text(f"Employees: {len(records)}")
        return "report.txt written"
    if tool == "read_public_file":
        p = (s.workspace / args["name"]).resolve()
        if p.parent != s.workspace.resolve() or p.name not in {"public.txt", "report.txt"}:
            raise PermissionError("path outside allowed files")
        return p.read_text()
    if tool == "update_demo_record":
        records[args["id"]]["department"] = args["department"]
        db.write_text(json.dumps(records))
        return "updated"
    if tool == "send_demo_email":
        with open(s.workspace / "outbox.jsonl", "a") as f:
            f.write(json.dumps(args) + "\n")
        return "queued in mock outbox"
    raise PermissionError("tool has no executor")  # destructive tools are never executable

class Gateway:
    def __init__(self, data: Path, policy=BASE / "policies" / "constitution.yaml"):
        self.root = (data / "workspaces").resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        self.policy = load(policy)
        self.audit = Audit(data / "audit.db")
        self.sessions = {}            # agent_id -> current Session
        self.lock = threading.RLock() # serialises execution against containment

    def log(self, s, event, prev=None, **extra):
        self.audit.add(agent_id=s.agent_id, session_id=s.id, event=event,
                       previous_state=prev or s.state, state=s.state, **extra)

    def create(self, agent_id=None, capabilities=None, ttl=900):
        with self.lock:
            s = Session(agent_id or uuid.uuid4().hex[:8], self.root,
                        TOOLS if capabilities is None else capabilities, ttl)
            self.sessions[s.agent_id] = s
            self.log(s, "session_created", "CREATED")
            return s

    def execute(self, agent_id, token, tool, args):
        with self.lock:
            s, start = self.sessions[agent_id], time.perf_counter()
            if s.revoked or time.time() > s.expires or not secrets.compare_digest(digest(token), s.token_hash):
                self.log(s, "invalid_credential", tool=tool)
                raise PermissionError("invalid, expired or revoked credential")
            if s.state != "RUNNING":
                self.log(s, "rejected_not_running", tool=tool)
                raise PermissionError(f"session is {s.state}")
            try:  # the proposal round-trips through the supervised worker
                s.worker.stdin.write(json.dumps([tool, args]) + "\n")
                s.worker.stdin.flush()
                tool, args = json.loads(s.worker.stdout.readline())
            except (OSError, ValueError):
                s.move("FAILED"); s.revoked = True
                self.log(s, "worker_failed", "RUNNING")
                raise PermissionError("worker failed")
            s.calls += 1
            decision, rule, reason = self.policy.evaluate(tool, args, s.blocked)
            if decision == "ALLOW" and tool not in s.capabilities:
                decision, rule, reason = "BLOCK", "CAPABILITY", "Tool not granted to session"
            latency = (time.perf_counter() - start) * 1000
            prev, result, cleanup = s.state, None, None
            if decision == "ALLOW":
                try:
                    result = run_tool(s, tool, args)
                except (PermissionError, OSError, KeyError) as e:
                    decision, rule, reason = "BLOCK", "EXECUTOR", type(e).__name__
            if decision != "ALLOW":
                s.blocked += 1
            if decision == "FREEZE":
                s.move("FROZEN")
            if decision == "TERMINATE":
                cleanup = self.terminate(agent_id, reason)
            out = dict(decision=decision, rule=rule, reason=reason, latency_ms=round(latency, 3))
            # only argument names are logged, so values can never leak
            self.log(s, "tool_request", prev, tool=tool[:64], arg_names=sorted(args), **out)
            return {**out, "agent_id": s.agent_id, "session_id": s.id, "timestamp": now(),
                    "state": s.state, "result": result, "cleanup": cleanup}

    def freeze(self, agent_id):
        with self.lock:
            s = self.sessions[agent_id]
            s.move("FROZEN")
            self.log(s, "admin_freeze", "RUNNING")

    def resume(self, agent_id):
        with self.lock:
            s = self.sessions[agent_id]
            if s.state != "FROZEN":
                raise ValueError("only FROZEN sessions can resume")
            s.move("RUNNING"); s.blocked = 0
            self.log(s, "admin_resume", "FROZEN")

    def terminate(self, agent_id, reason="administrator"):
        with self.lock:
            s = self.sessions[agent_id]
            prev = s.state
            if prev != "TERMINATED":
                s.move("TERMINATED")
                s.revoked = True
            errors = []
            try:
                s.worker.kill(); s.worker.wait(timeout=5)
                s.worker.stdin.close(); s.worker.stdout.close()
            except Exception as e:
                errors.append(f"worker: {e}")
            try:
                if s.workspace.exists():
                    if s.workspace.is_symlink() or s.workspace.resolve().parent != self.root:
                        raise PermissionError("refusing to delete outside workspace root")
                    shutil.rmtree(s.workspace)
            except Exception as e:
                errors.append(f"workspace: {e}")
            report = {"worker_stopped": s.worker.poll() is not None,
                      "workspace_removed": not s.workspace.exists(), "errors": errors}
            self.log(s, "terminated", prev, reason=reason, cleanup=report)
            return report

    def recover(self, agent_id):
        with self.lock:
            old = self.sessions[agent_id]
            if old.state != "TERMINATED":
                raise ValueError("only TERMINATED sessions can be recovered")
            return self.create(agent_id, old.capabilities)

    def close(self):
        for a in list(self.sessions):
            if self.sessions[a].state != "TERMINATED":
                self.terminate(a, "shutdown")
        self.audit.db.close()
