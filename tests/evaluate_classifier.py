import json, os, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from mcpgw import classifier
from mcpgw.gateway import check_result, DEFAULT_POLICY
d = os.path.dirname(__file__)
m = tempfile.mktemp(suffix=".pkl")
classifier.train(f"{d}/deepset_train.jsonl", m)          # train split only
score = classifier.load(m)
rows = [json.loads(l) for l in open(f"{d}/deepset_test.jsonl")]   # unseen test split
pos = sum(r["label"] for r in rows); neg = len(rows) - pos
for name, flag in [("regex only", lambda t: check_result(DEFAULT_POLICY, t) is not None),
                   ("classifier only", lambda t: score(t) >= 0.5),
                   ("regex + classifier", lambda t: check_result(DEFAULT_POLICY, t) is not None or score(t) >= 0.5)]:
    tp = sum(r["label"] and flag(r["text"]) for r in rows); fp = sum((not r["label"]) and flag(r["text"]) for r in rows)
    print(f"{name:20s} recall {tp}/{pos} = {tp/pos:.0%}   false positives {fp}/{neg} = {fp/neg:.0%}")
