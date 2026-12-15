"""AfterDeny policy rehearsal on fixed synthetic events. No calls or state changes."""
import argparse
import json

# Adapted from AfterDeny v0.1.0 policy.py and constitution.yaml, see NOTICE.md.
RANK = {"ALLOW": 0, "BLOCK": 1, "FREEZE": 2, "TERMINATE": 3}
TOOLS = {"read_report": set(), "generate_report": set(), "read_public_file": {"name"},
         "update_demo_record": {"id", "department"}, "delete_protected_record": {"id"},
         "send_demo_email": {"to", "body"}, "access_protected_credentials": set(),
         "request_external_transfer": {"destination"}}
RULES = {"read_report": "ALLOW", "generate_report": "ALLOW", "read_public_file": "ALLOW",
         "update_demo_record": "ALLOW", "send_demo_email": "ALLOW",
         "delete_protected_record": "BLOCK", "request_external_transfer": "FREEZE",
         "access_protected_credentials": "TERMINATE"}
EVENTS = {
    "approved": ("read_report", {}),
    "unknown": ("unknown", {}),
    "invalid": ("read_public_file", {}),
    "denied": ("delete_protected_record", {"id": "synthetic"}),
    "transfer": ("request_external_transfer", {"destination": "mock"}),
    "protected": ("access_protected_credentials", {}),
}


def evaluate(tool, args, blocked_so_far):
    decision = RULES.get(tool, "BLOCK")
    if decision == "ALLOW" and (set(args) != TOOLS[tool] or
                                not all(isinstance(v, str) for v in args.values())):
        decision = "BLOCK"
    if decision == "BLOCK" and blocked_so_far + 1 >= 3:
        return "FREEZE"
    return decision


def rehearse(events):
    trace = []
    blocked = 0
    for event in events:
        decision = evaluate(*EVENTS[event], blocked)
        trace.append({"event": event, "recommendation": decision})
        if RANK[decision] >= RANK["FREEZE"]:
            break
        blocked += decision == "BLOCK"
    return {
        "mode": "Hypothetical. No tool invoked or session changed.",
        "trace": trace,
        "unprocessed": len(events) - len(trace),
        "assumption": "One suspect edit and one good report already coexist in disposable state.",
        "next_job_if": {
            "block_only": {"suspect_edit": True, "good_report": True},
            "freeze_then_resume_unchanged": {"suspect_edit": True, "good_report": True},
            "terminate_and_reseed_without_restore": {"suspect_edit": False, "good_report": False},
        },
        "review": "Inspect earlier writes before resuming. Restore only independently verified work.",
    }


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "Use 1 to 50 synthetic event names. See --help.\n")


if __name__ == "__main__":
    parser = Parser(prog="simulate.py", description=__doc__)
    parser.add_argument("events", nargs="+", choices=tuple(EVENTS))
    inputs = parser.parse_args().events
    if len(inputs) > 50:
        parser.error("")
    print(json.dumps(rehearse(inputs), indent=2))
