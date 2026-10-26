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
