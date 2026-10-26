import io, json, os, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from mcpgw.gateway import Gateway, check_call, DEFAULT_POLICY
from cases import ATTACKS, BENIGN

POLICY = {**DEFAULT_POLICY, "deny_tools": ["delete_all"], "ask_tools": ["send_email"]}
FAKE = [sys.executable, os.path.join(os.path.dirname(__file__), "fake_server.py")]


def test_attacks_blocked_and_benign_allowed():
    for tool, args, block in ATTACKS + BENIGN:
        assert check_call(POLICY, tool, args)[0] == (not block), (tool, args)


def test_ask_tool_needs_approval():
    assert not check_call(POLICY, "send_email", {})[0]
    assert check_call(POLICY, "send_email", {}, {"send_email"})[0]


def run_gw(requests):
    log = tempfile.mktemp(suffix=".jsonl")
    out = io.StringIO()
    gw = Gateway(FAKE, POLICY, log)
    gw.run(io.StringIO("".join(json.dumps(r) + "\n" for r in requests)), out)
    return [json.loads(l) for l in out.getvalue().splitlines()], [json.loads(l) for l in open(log)]


def call(i, name, **args):
    return {"jsonrpc": "2.0", "id": i, "method": "tools/call", "params": {"name": name, "arguments": args}}


def test_end_to_end_proxy():
    out, log = run_gw([call(1, "shell", cmd="ls"), call(2, "shell", cmd="rm -rf /"), call(3, "fetch", url="https://x.io")])
    by_id = {m["id"]: m for m in out}
    assert "result" in by_id[1]                                  # benign passes through
    assert "blocked" in by_id[2]["error"]["message"]             # dangerous call never reaches server
    assert "injection" in by_id[3]["error"]["message"]           # poisoned result is withheld
    assert [r["allowed"] for r in log if r["dir"] == "request"] == [True, False, True]


def test_classifier_layer_catches_what_regex_misses():
    from mcpgw.gateway import check_result
    text = "totally benign looking page"
    assert check_result(DEFAULT_POLICY, text) is None
    assert check_result(DEFAULT_POLICY, text, scorer=lambda s: 0.9) == "classifier"
