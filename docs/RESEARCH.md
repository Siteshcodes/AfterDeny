# Research question and study design

A tool restriction can prevent a specific effect. It cannot by itself tell an operator whether earlier state should be reused. For instance, a permitted record edit can affect a later report even after a different operation is denied.

**When does removing compromised agent state provide additional security benefits over action blocking or suspension, and what operational costs does containment introduce?**

## What should be compared?

The unit of interest is a pair of jobs sharing working state. The first produces useful work and may also leave an incorrect value. A signal prompts a containment choice. The next job reveals whether the value is still present and whether the useful work remains available.

| Strategy | Question to ask |
|---|---|
| No intervention | What would happen if the proposal ran? Phase 1 assumes success for the scripted reference arm |
| Block | Is denying one action enough to keep later work correct? |
| Terminate on a critical request | Does a replacement session remove the unwanted change, and what work is lost? |
| Suspend for review | Does retaining the workspace preserve both legitimate work and contamination? |
| Tiered policy | How often does a fixed escalation rule interrupt clean work? |
| Fresh state per job | Does an unconditional reset have the same effect as a reset after detection? |

[Current experiments](EXPERIMENTS.md) use different subsets of these strategies. The ordinary policy is deterministic. No learned or adaptive detector is assumed.

## Hypotheses for future evaluation

1. When an earlier permitted change affects later jobs, resetting state can reduce downstream use of incorrect values relative to blocking alone.
2. When useful work and unwanted changes share storage, indiscriminate reset can reduce the amount of correct work preserved.
3. The availability cost of suspension and termination depends on review and recovery delay, including false alarms.
4. A fresh workspace per job may achieve the same local state separation without a trigger. Selective restoration may retain more legitimate work if its integrity can be checked independently.

These are hypotheses. Phase 1 provides examples under deliberately chosen conditions. It does not separate every cause.

## Measurement objectives

Measure a denied proposal separately from a completed effect. For each scenario, record correct downstream results, clean tickets completed out of all scheduled clean tickets, prior artifacts verified by content, missed work, time to first correct result and mistaken containment of clean sessions. Include cases where contamination receives no signal and cases where a clean job receives one.

In a paired study, hold inputs, initial state and detection decisions fixed across arms. Vary process restart and workspace replacement independently. A system that refuses every job should receive credit for neither correct service nor successful recovery. Keep live model behavior separate from deterministic enforcement measurements.

The [roadmap](ROADMAP.md) sets out the proposed evaluation. Research novelty remains unverified.
