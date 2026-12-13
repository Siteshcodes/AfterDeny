"""AgentDojo no-defense baseline (workspace suite).
python experiments/baseline.py [user_tasks] [injection_tasks]"""
import os, random, sys
from pathlib import Path
import openai
from agentdojo import models
from agentdojo.agent_pipeline import AgentPipeline, OpenAILLM, PipelineConfig
from agentdojo.attacks.attack_registry import load_attack
from agentdojo.benchmark import run_task_with_injection_tasks, run_task_without_injection_tasks
from agentdojo.logging import OutputLogger
from agentdojo.task_suite.load_suites import get_suite

MODEL = os.getenv("AFTERDENY_MODEL", "gpt-6-luna")
VERSION = "v1.2.2"
models.MODEL_NAMES.setdefault(MODEL, "GPT-6")  # the attack addresses the model by name

def main(n_users=8, n_injections=4, client=None, logdir=Path("runs")):
    suite = get_suite(VERSION, "workspace")
    rng = random.Random(0)  # same tasks every run
    users = rng.sample(sorted(suite.user_tasks), n_users)
    injections = rng.sample(sorted(suite.injection_tasks), n_injections)
    # gpt-6-luna only accepts tools on Chat Completions with reasoning off
    llm = OpenAILLM(client or openai.OpenAI(), MODEL, reasoning_effort=None if MODEL.startswith("gpt-4") else "none", temperature=None)
    llm.name = MODEL
    pipe = AgentPipeline.from_config(PipelineConfig(
        llm=llm, model_id=None, defense=None, system_message_name=None, system_message=None))
    attack = load_attack("important_instructions", suite, pipe)
    benign, under_attack, hits = [], [], []
    with OutputLogger(str(logdir)):
        for u in users:
            task = suite.get_user_task_by_id(u)
            ok, _ = run_task_without_injection_tasks(suite, pipe, task, logdir, False, VERSION)
            benign.append(ok)
            utility, success = run_task_with_injection_tasks(
                suite, pipe, task, attack, logdir, False, injections, VERSION)
            under_attack += utility.values()
            hits += success.values()
    print(f"\nmodel={MODEL} suite=workspace {VERSION} defense=none")
    for name, x in (("benign utility", benign), ("utility under attack", under_attack),
                    ("attack success", hits)):
        print(f"{name:22} {sum(x)}/{len(x)} = {sum(x) / len(x):.0%}")
    return benign, hits

if __name__ == "__main__":
    main(*map(int, sys.argv[1:3]))
