# Contributing to AfterDeny

Start with the [research question](docs/RESEARCH.md) and [Phase 1 boundaries](docs/LIMITATIONS.md). Use issues for ordinary bugs, documentation corrections and proposals. Follow the [security policy](SECURITY.md) for sensitive findings.

## Run the local checks

Follow the platform-specific [setup instructions](README.md#installation) through virtual environment activation. From `backend/` run the following commands.

```sh
python -m pip install -r requirements.txt
python -m pytest -q tests
python -m pytest -q tests/test_bench.py
```

Dependency installation requires package access. The tests need no server or model key. They run local synthetic tools and a stand-in client. The [experiment guide](docs/EXPERIMENTS.md) includes the commands to reproduce the three scripted comparisons. Neither standalone model runner belongs in an offline test.

## Propose a change

- For a bug, report the version, environment, smallest synthetic example and expected versus observed result. Remove secrets and private paths.
- For a research proposal, identify the question, comparison arms, control variables, expected effects and measurement denominators. Distinguish model behavior, policy outcomes and effects on stored state.
- Use descriptive Python names, small functions, type annotations for new interfaces and existing Pydantic conventions for request and policy schemas. Keep rules, execution and evaluation responsibilities distinct.
- Test successful and denied behavior. Use temporary directories, close gateways and verify actual state changes. Keep tests deterministic and independent of provider credentials.

## Pull requests

Branch from `main` and keep each change focused. Explain the behavior affected and include the offline test command and result. Update the relevant documentation when a contract changes. Label proposed capabilities as planned until demonstrated.

Check `git diff --cached --name-only` before committing. Exclude environments, keys, machine paths, raw model logs, local review material, runtime databases and workspaces. Share only reviewed synthetic fixtures and aggregate results. Do not rely on a paid experiment to reproduce a pull request.
