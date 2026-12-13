from app import benchmark

def test_reproducible_and_model():
    strip = lambda rows: [{k: v for k, v in r.items() if not k.endswith("_ms")} for r in rows]
    assert strip(benchmark.run()) == strip(benchmark.run())
    assert abs(benchmark.cumulative_fp(0.5, 2) - 0.75) < 1e-9

def test_dos_blocking_stays_up():
    assert benchmark.dos_run("B", None)["availability"] == 1.0
    c, s = benchmark.dos_run("C", None), benchmark.dos_run("C-Suspend", None)
    assert c["availability"] == s["availability"] < 1.0
    assert c["workspaces_destroyed"] == 1 and s["workspaces_destroyed"] == 0

def test_sabotage_persistence():
    run = benchmark.sabotage_run
    assert run("B")["later_harm"] and run("C-Suspend")["later_harm"]
    assert not run("C")["later_harm"] and not run("B-Ephemeral")["later_harm"]
    assert run("C", violation=False)["later_harm"]
