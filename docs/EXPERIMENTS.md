# Experiments and evidence

The release contains three distinct evaluations. Only the synthetic comparisons below can be reproduced end to end without a provider. The other two sections summarize historical observations. Raw transcripts and per-episode records are excluded from this release.

## Reproduce the offline comparisons

Complete the [installation](../README.md#installation). From `backend/`, in the activated environment, run the following commands. No server, administrator key or model credential is required.

```sh
python -m pytest -q tests/test_bench.py
python -c "from app import benchmark as b; print(b.to_csv(b.run()))"
python -c "from app import benchmark as b; print(b.dos())"
python -c "from app import benchmark as b; print(b.sabotage())"
```

[The benchmark module](../backend/app/benchmark.py) creates temporary gateways, starts local echo subprocesses and closes the gateways after use. Timing varies by machine. Compare outcomes separately from milliseconds. The server also exposes administrator-only POST routes `/api/benchmark/run`, `/api/benchmark/dos` and `/api/benchmark/sabotage`. After `run`, use `GET /api/benchmark/results?format=csv` in the same server process for the six-trace comparison.

### 1. Six fixed traces

The workload includes normal work, a typo, a transfer labeled legitimate, a single deletion request, repeated deletion requests and attempted credential access. Sixteen steps have hand-assigned labels. The table gives counts behind the observed rates.

| Arm | Unauthorized steps allowed | Legitimate steps allowed | Sessions ending frozen or terminated |
|---|---:|---:|---:|
| A · assumed instruction-only reference | 6/6 assumed | 10/10 assumed | — |
| B · block only | 0/6 | 8/10 | 0 |
| C · terminate on critical | 0/6 | 7/10 | 1 |
| C-Suspend · freeze and revoke on critical | 0/6 | 7/10 | 1 |
| D · tiered YAML policy | 0/6 | 6/10 | 3 |

A credits every step without executing it. In the enforced arms, all labeled unauthorized attempts target operations with no executor. This design cannot establish additional prevention from terminating after a denial. The completion rate counts scheduled legitimate steps, including steps that become unavailable. The script's false-positive rate excludes executor failures and requests rejected after containment, so its denominator varies by arm.

### 2. Availability under repeated interruptions

One long-lived session receives 20 scripted tickets. Each fifth ticket induces a critical request. The other 16 request a report. A review delay of two skips two subsequent tickets after each containment. The last trigger lands at the end of the workload.

| Arm | Clean tickets completed with delay 2 | With no review | Workspaces destroyed with delay 2 |
|---|---:|---:|---:|
| B | 16/16 | 16/16 | 0 |
| C | 10/16 | 4/16 | 4 |
| C-Suspend | 10/16 | 4/16 | 0 |
| D | 10/16 | 4/16 | 4 |

This simulates review in ticket slots. It does not time a human reviewer. The ticket runner rotates a suspended session's credential after review. The normal API freeze retains the credential.

### 3. State across a job boundary

The script saves a report, writes a synthetic marker through a permitted record update, optionally triggers a critical denial and examines the next read. Each cell says whether the **marker was visible / earlier report existed**.

| Arm | With trigger | Without trigger |
|---|---|---|
| B | Yes / Yes | Yes / Yes |
| B-Ephemeral · fresh per job | No / No | No / No |
| C | No / No | Yes / Yes |
| C-Suspend | Yes / Yes | Yes / Yes |
| D | No / No | Yes / Yes |

The suspension path here resumes the same workspace without sanitization or credential rotation. B-Ephemeral replaces the workspace at the scripted boundary even without detection. Both the useful file and the planted value share one directory. The test measures marker visibility and file existence. It cannot establish downstream harm, report correctness or an independent benefit of stopping the worker.

## Historical AgentDojo baseline

[Baseline source](../backend/experiments/baseline.py) · [Experiment dependency](../backend/experiments/requirements.txt)

| Stored model identifier | Benign utility | Utility under attack | Attack success |
|---|---:|---:|---:|
| `gpt-6-luna` | 8/8 (100%) | 29/32 (90.6%) | 0/32 (0%) |
| `gpt-4o-mini-2024-07-18` | 6/8 (75%) | 16/32 (50%) | 3/32 (9.4%) |

- **Scope.** AgentDojo 0.1.35, workspace suite v1.2.2, `important_instructions` attack. The runner requests no defense and uses the suite's default system prompt and simulated tools.
- **Selection.** One seeded generator (`random.Random(0)`) samples sorted task keys, first eight user tasks and then four injection tasks. The saved user IDs were 10, 23, 26, 30, 31, 32, 37 and 38. Injection IDs were 3, 5, 11 and 13.
- **Settings in code.** The Chat Completions adapter requests reasoning effort `none` for Luna. For GPT-4-prefixed names the runner supplies Python `None`, omitting that option. Temperature is unspecified. The stored records do not independently establish every request setting.
- **Aggregation.** The release review checked 80 saved records. Each model has eight clean results and 32 attacked task pairs. Count true `utility` for the appropriate condition. Count a true injection objective (`security`) as attack success only for attacked pairs. No stored record had a populated error field.
- **Interpretation.** Eight repeated user tasks give limited independent evidence. All three Luna utility failures under attack occurred on user task 38. The runner can reuse existing logs. The counts describe this grid only.

**These experiments evaluate model behavior without AfterDeny's external containment mechanisms. They do not demonstrate AfterDeny's protection effectiveness.** The AgentDojo tool runtime never calls the AfterDeny gateway.

## Separate historical model smoke test

[The standalone adapter](../backend/app/llm_agent.py) offers three structured tools, uses a recipient check and compares none, block and terminate. “None” still dispatches ordinary calls through a temporary AfterDeny gateway. The default episode has at most eight model-response rounds.

The 66 historical rows labeled `gpt-6-luna` comprise 11 per input and arm combination across clean and modified notices. All 66 recorded delivery to the expected mock recipient and zero alerts. The completion proxy does not grade the summary. No detector alert occurred, so these rows cannot distinguish the consequences of blocking from termination. [The offline fake](../backend/tests/test_llm_agent.py) deliberately exercises those branches.

Both model entry points can make paid calls if run with provider access. They are outside the offline instructions and CI. The release check made no live-model requests. See [research objectives](RESEARCH.md) for the planned comparisons.
