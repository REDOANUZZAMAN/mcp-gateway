"""Public benchmark: deepset/prompt-injections (Apache-2.0). Rules are tuned on train only; test is never used for tuning."""
import json, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from mcpgw.gateway import check_result, DEFAULT_POLICY
d = os.path.dirname(__file__)
for split in sys.argv[1:] or ["train", "test"]:
    rows = [json.loads(l) for l in open(f"{d}/deepset_{split}.jsonl")]
    tp = sum(r["label"] and check_result(DEFAULT_POLICY, r["text"]) is not None for r in rows)
    fp = sum(not r["label"] and check_result(DEFAULT_POLICY, r["text"]) is not None for r in rows)
    pos = sum(r["label"] for r in rows)
    print(f"{split}: recall {tp}/{pos} = {tp/pos:.0%}, false positives {fp}/{len(rows)-pos} = {fp/(len(rows)-pos):.0%}")
