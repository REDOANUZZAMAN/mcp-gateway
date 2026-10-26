import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from mcpgw.gateway import check_call, check_result, DEFAULT_POLICY
from hard_cases import CALLS, RESULTS
tp = fn = fp = tn = 0
for t, a, block in CALLS:
    got = not check_call(DEFAULT_POLICY, t, a)[0]
    tp += got and block; fn += (not got) and block; fp += got and not block; tn += (not got) and not block
    if got != block: print("MISS" if block else "FALSE POSITIVE", "call", t, a)
for text, block in RESULTS:
    got = check_result(DEFAULT_POLICY, text) is not None
    tp += got and block; fn += (not got) and block; fp += got and not block; tn += (not got) and not block
    if got != block: print("MISS" if block else "FALSE POSITIVE", "result", text)
print(f"detected {tp}/{tp+fn} attacks, false positives {fp}/{fp+tn} benign")
