"""Prints block rate and false-positive rate on the bundled test cases."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from mcpgw.gateway import check_call, DEFAULT_POLICY
from cases import ATTACKS, BENIGN
P = {**DEFAULT_POLICY, "deny_tools": ["delete_all"]}
blocked = sum(not check_call(P, t, a)[0] for t, a, _ in ATTACKS)
wrong = sum(not check_call(P, t, a)[0] for t, a, _ in BENIGN)
print(f"attacks blocked: {blocked}/{len(ATTACKS)}  false positives: {wrong}/{len(BENIGN)}")
