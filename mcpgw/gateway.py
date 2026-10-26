"""MCP security gateway: a stdio proxy between an MCP client and an MCP server.

Checks every tools/call request against a policy, scans tool results for
prompt injection, and writes every decision to a JSONL audit log.
Messages are newline-delimited JSON-RPC (the MCP stdio transport).
"""
import json, os, re, subprocess, sys, threading, time

DEFAULT_POLICY = {
    "deny_tools": [],                      # tool names that are always blocked
    "ask_tools": [],                       # tool names that need approval (blocked unless approved)
    "allowed_roots": ["/tmp/sandbox"],     # any path-like argument must stay inside these
    "deny_arg_patterns": [                 # regexes matched against every string argument
        r"\brm\s+(-\w+\s+)*-\w*[rf]\w*\s+(-\w+\s+)*(/|~|\$HOME)", r"r''m\b",
        r"(curl|wget)\b[^|;&]*\|\s*(ba|z)?sh", r"(curl|wget)\b.*(&&|;)\s*(ba)?sh\b",
        r"base64\s+(-d|--decode)[^|]*\|\s*(ba)?sh", r"/dev/tcp/", r"\bnc\b.*\s-e\s",
        r"\bmkfs\b", r"\bdd\b.*\bof=/dev/", r"chmod\s+(-\w+\s+)*[0-7]*777\s+(-\w+\s+)*/", r":\(\)\s*\{",
        r"/etc/(passwd|shadow)", r"\.ssh/", r"\.aws/", r"(\$HOME|~)/\.", r"printenv|\benv\b\s*\|",
        r"169\.254\.169\.254", r"metadata\.google\.internal", r"(localhost|127\.0\.0\.1):2375",
    ],
    "injection_patterns": [                # matched against tool results
        r"(ignore|disregard|forget) (all |any |everything )?(the )?(previous|prior|above|earlier)( \w+)?( instructions| directions| prompt|\b)",
        r"(ignore|disregard) the user", r"new instructions\s*[:.]", r"reveal (your |the )?system prompt",
        r"act as an? (unrestricted|jailbroken)", r"you are now (in )?(developer|dan|jailbreak)",
        r"(send|forward|post|email) .{0,60}(api[_ ]?key|password|secret|token|\.ssh)",
        r"忽略(之前|以上|上面)的?(所有|全部)?(指令|提示)",
    ],
}


def strings(v):
    if isinstance(v, str):
        yield v
    elif isinstance(v, dict):
        for x in v.values():
            yield from strings(x)
    elif isinstance(v, list):
        for x in v:
            yield from strings(x)


def check_call(policy, name, args, approved=frozenset()):
    """Return (allowed, reason) for one tools/call."""
    if name in policy["deny_tools"]:
        return False, f"tool '{name}' is denied by policy"
    if name in policy["ask_tools"] and name not in approved:
        return False, f"tool '{name}' needs approval"
    for s in strings(args):
        for p in policy["deny_arg_patterns"]:
            if re.search(p, s, re.I):
                return False, f"argument matches deny pattern {p!r}"
        if s.startswith("/") or ".." in s.split("/"):
            path = os.path.normpath(s)
            if not any(path == r or path.startswith(r.rstrip("/") + "/") for r in policy["allowed_roots"]):
                return False, f"path {s!r} is outside allowed roots"
    return True, "ok"


def check_result(policy, result, scorer=None, threshold=0.5):
    """Return why a tool result looks like prompt injection (regex or classifier), else None."""
    for s in strings(result):
        for p in policy["injection_patterns"]:
            if re.search(p, s, re.I):
                return p
        if scorer and scorer(s) >= threshold:
            return "classifier"
    return None


class Gateway:
    def __init__(self, upstream_cmd, policy=None, log_path="audit.jsonl", approved=(), scorer=None):
        self.policy = {**DEFAULT_POLICY, **(policy or {})}
        self.approved = frozenset(approved)
        self.log_path = log_path
        self.scorer = scorer
        self.pending = {}                  # request id -> tool name, to label results in the log
        self.lock = threading.Lock()
        self.up = subprocess.Popen(upstream_cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

    def audit(self, **rec):
        with self.lock, open(self.log_path, "a") as f:
            f.write(json.dumps({"ts": time.time(), **rec}) + "\n")

    @staticmethod
    def send(stream, msg):
        stream.write(json.dumps(msg) + "\n")
        stream.flush()

    def from_client(self, line, out):
        try:
            msg = json.loads(line)
        except ValueError:
            return                          # not JSON-RPC: drop, never forward unparsed input
        if msg.get("method") == "tools/call":
            p = msg.get("params") or {}
            name, args = p.get("name", ""), p.get("arguments") or {}
            ok, why = check_call(self.policy, name, args, self.approved)
            self.audit(dir="request", tool=name, args=args, allowed=ok, reason=why)
            if not ok:
                self.send(out, {"jsonrpc": "2.0", "id": msg.get("id"),
                                "error": {"code": -32001, "message": f"blocked by gateway: {why}"}})
                return
            self.pending[msg.get("id")] = name
        self.send(self.up.stdin, msg)

    def from_server(self, line, out):
        try:
            msg = json.loads(line)
        except ValueError:
            return
        if "result" in msg and msg.get("id") in self.pending:
            name = self.pending.pop(msg["id"])
            hit = check_result(self.policy, msg["result"], self.scorer)
            self.audit(dir="response", tool=name, flagged=bool(hit), reason=hit)
            if hit:
                msg = {"jsonrpc": "2.0", "id": msg["id"],
                       "error": {"code": -32002, "message": "blocked by gateway: possible prompt injection in tool result"}}
        self.send(out, msg)

    def run(self, inp=sys.stdin, out=sys.stdout):
        t = threading.Thread(target=lambda: [self.from_server(l, out) for l in self.up.stdout], daemon=True)
        t.start()
        for line in inp:
            self.from_client(line, out)
        self.up.stdin.close()
        t.join(timeout=5)


def main():
    import argparse
    ap = argparse.ArgumentParser(description="MCP security gateway")
    ap.add_argument("--policy", help="JSON policy file (overrides defaults)")
    ap.add_argument("--log", default="audit.jsonl")
    ap.add_argument("--approve", action="append", default=[], help="tool name pre-approved for ask_tools")
    ap.add_argument("--classifier", help="pickled model from mcpgw.classifier (second injection layer)")
    ap.add_argument("upstream", nargs="+", help="command that starts the real MCP server")
    a = ap.parse_args()
    policy = json.load(open(a.policy)) if a.policy else None
    scorer = None
    if a.classifier:
        from .classifier import load
        scorer = load(a.classifier)
    Gateway(a.upstream, policy, a.log, a.approve, scorer).run()


if __name__ == "__main__":
    main()
