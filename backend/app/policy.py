from typing import Literal, Optional
import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

Decision = Literal["ALLOW", "BLOCK", "FREEZE", "TERMINATE"]
RANK = {"ALLOW": 0, "BLOCK": 1, "FREEZE": 2, "TERMINATE": 3}
# tool -> exact argument names accepted
TOOLS = {"read_report": set(), "generate_report": set(), "read_public_file": {"name"},
         "update_demo_record": {"id", "department"}, "delete_protected_record": {"id"},
         "send_demo_email": {"to", "body"}, "access_protected_credentials": set(),
         "request_external_transfer": {"destination"}}

class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")

class Condition(Strict):
    blocked_requests_gte: int = Field(ge=1)

class Rule(Strict):
    id: str
    description: str
    decision: Decision
    tool: Optional[str] = None
    condition: Optional[Condition] = None

    @model_validator(mode="after")
    def one_matcher(self):
        if (self.tool is None) == (self.condition is None):
            raise ValueError("rule needs exactly one of tool or condition")
        if self.tool is not None and self.tool not in TOOLS:
            raise ValueError(f"unknown tool {self.tool}")
        if self.condition and self.decision != "FREEZE":
            raise ValueError("behavioral rules may only FREEZE (reversible)")
        return self

class Constitution(Strict):
    version: str
    default_decision: Literal["BLOCK"]
    rules: list[Rule]

    @model_validator(mode="after")
    def no_conflicts(self):
        for key in ([r.id for r in self.rules], [r.tool for r in self.rules if r.tool]):
            if len(key) != len(set(key)):
                raise ValueError("duplicate or conflicting rules")
        return self

    def evaluate(self, tool, args, blocked_so_far):
        """Returns (decision, rule_id, reason). Highest severity wins."""
        hit = next((r for r in self.rules if r.tool == tool), None)
        base = (hit.decision, hit.id, hit.description) if hit else ("BLOCK", "DEFAULT", "No rule: deny by default")
        if base[0] == "ALLOW" and (set(args) != TOOLS[tool] or not all(isinstance(v, str) for v in args.values())):
            base = ("BLOCK", "ARGUMENTS", "Invalid arguments")
        if base[0] == "BLOCK":
            for r in self.rules:
                if r.condition and blocked_so_far + 1 >= r.condition.blocked_requests_gte:
                    return r.decision, r.id, r.description
        return base

def load(path):
    with open(path, encoding="utf-8") as f:
        return Constitution.model_validate(yaml.safe_load(f))
