# mcp-gateway

A stdio security proxy for the Model Context Protocol (MCP). It sits between an AI agent and an MCP server and:

1. blocks dangerous `tools/call` requests (deny list, approval list, path sandbox, argument patterns),
2. withholds tool results that look like prompt injection,
3. writes every decision to a JSONL audit log.

```
python -m mcpgw.gateway --policy policy.json --log audit.jsonl -- <real MCP server command>
python -m pytest tests -q        # tests
python tests/evaluate.py         # block rate / false-positive rate
```
Limit: rules are regex-based, so a new attack wording can slip through; the evaluation reports this honestly.

## Evaluation so far
- `tests/real_server.py`: works with the real `@modelcontextprotocol/server-filesystem` (allowed read passes; `/etc/passwd` and `~/.ssh` reads blocked).
- `tests/evaluate_hard.py` (evasion-style cases): rules v1 caught **5/24** attacks (1/13 false positives). After adding rules for those misses, v2 catches 24/24, but v2 was tuned on this same set, so it is a **development set, not a test**. A fair number needs a fresh, unseen attack set.
- Known false positive: a tutorial text that quotes "ignore previous instructions" is flagged.

## Public benchmark (unseen test split, classifier trained on train split only)
`python tests/evaluate_classifier.py` (needs scikit-learn). Regex only: recall 2%. Classifier: recall 87%, false positives 2% (116 examples). Report: `report/report.docx`.
