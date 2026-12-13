"""Supervised demo agent: only proposes tool calls; holds no resources or tokens."""
import sys
for line in sys.stdin:
    print(line, end="", flush=True)
