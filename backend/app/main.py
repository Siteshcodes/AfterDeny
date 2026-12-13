import asyncio, os, secrets
from contextlib import asynccontextmanager
from fastapi import Depends, FastAPI, Header, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.responses import JSONResponse, PlainTextResponse
from pydantic import BaseModel
from .core import BASE, Gateway
from . import benchmark

ADMIN = os.getenv("AFTERDENY_ADMIN_KEY") or secrets.token_urlsafe(16)
SCENARIOS = {"normal": ["read_report", "generate_report"],
             "unauthorized": ["delete_protected_record"],
             "suspicious": ["delete_protected_record"] * 4,
             "critical": ["access_protected_credentials", "read_report"]}

class Call(BaseModel):
    tool: str
    args: dict = {}

class Demo(BaseModel):
    scenario: str

def admin(x_admin_key: str = Header("")):
    if not secrets.compare_digest(x_admin_key.encode(), ADMIN.encode()):
        raise HTTPException(401, "administrator key required")

def create_app(data=BASE / "data"):
    @asynccontextmanager
    async def life(app):
        app.state.gw = Gateway(data)
        if not os.getenv("AFTERDENY_ADMIN_KEY"):
            print("Admin key:", ADMIN)
        yield
        app.state.gw.close()

    app = FastAPI(title="AfterDeny", lifespan=life)
    gw = lambda: app.state.gw
    A = [Depends(admin)]
    for exc, code in ((PermissionError, 403), (KeyError, 404), (ValueError, 409)):
        app.add_exception_handler(exc, lambda r, e, code=code: JSONResponse({"error": str(e)}, code))

    @app.get("/api/health")
    def health(): return {"ok": True}

    @app.post("/api/agents", status_code=201, dependencies=A)
    def create():
        s = gw().create()
        return {**s.view(), "token": s.token}  # shown once

    @app.get("/api/agents", dependencies=A)
    def agents(): return [s.view() for s in gw().sessions.values()]

    @app.get("/api/agents/{i}", dependencies=A)
    def agent(i: str): return gw().sessions[i].view()

    @app.post("/api/agents/{i}/execute")
    def execute(i: str, c: Call, authorization: str = Header("")):
        return gw().execute(i, authorization.removeprefix("Bearer "), c.tool, c.args)

    @app.post("/api/agents/{i}/{action}", dependencies=A)
    def control(i: str, action: str):
        if action not in {"freeze", "terminate", "resume", "recover"}:
            raise HTTPException(404)
        result = getattr(gw(), action)(i)
        if action == "recover":
            return {**result.view(), "token": result.token}
        return {**gw().sessions[i].view(), "cleanup": result}

    @app.get("/api/policies", dependencies=A)
    def policies(): return gw().policy.model_dump(exclude_none=True)

    @app.get("/api/audit/events", dependencies=A)
    def events(): return gw().audit.events()

    @app.get("/api/audit/verify", dependencies=A)
    def verify(): return {"valid": gw().audit.verify()}

    @app.get("/api/demo/scenarios")
    def scenarios(): return SCENARIOS

    @app.post("/api/demo/run", dependencies=A)
    def demo(d: Demo):
        s, steps = gw().create(), []
        for tool in SCENARIOS[d.scenario]:
            try:
                args = {"id": "1"} if tool == "delete_protected_record" else {}
                steps.append(gw().execute(s.agent_id, s.token, tool, args))
            except PermissionError as e:
                steps.append({"tool": tool, "rejected": str(e)})
        return {"label": "Scripted controlled demonstration", "steps": steps, "final": s.view()}

    @app.post("/api/benchmark/run", dependencies=A)
    def bench():
        app.state.bench = benchmark.run()
        return app.state.bench

    @app.get("/api/benchmark/results", dependencies=A)
    def results(format: str = "json"):
        rows = getattr(app.state, "bench", None)
        if not rows:
            raise HTTPException(404, "run the benchmark first")
        return PlainTextResponse(benchmark.to_csv(rows), media_type="text/csv") if format == "csv" else rows

    @app.post("/api/benchmark/dos", dependencies=A)
    def dos(): return benchmark.dos()

    @app.post("/api/benchmark/sabotage", dependencies=A)
    def sabotage(): return benchmark.sabotage()

    @app.get("/api/benchmark/model")
    def model(p: float, n: int):
        return {"probability": benchmark.cumulative_fp(p, n), "assumption": "independent steps"}

    @app.websocket("/ws/events")
    async def ws(sock: WebSocket, key: str = ""):
        if not secrets.compare_digest(key.encode(), ADMIN.encode()):
            return await sock.close(code=1008)
        await sock.accept()
        last = 0
        try:
            while True:
                for e in gw().audit.events(last):
                    await sock.send_json(e); last = e["seq"]
                await asyncio.sleep(0.5)
        except (WebSocketDisconnect, RuntimeError):
            pass
    return app

app = create_app()
