"""Drive the real @modelcontextprotocol/server-filesystem through the gateway."""
import json, os, subprocess, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
cmd = [sys.executable, "-m", "mcpgw.gateway", "--log", "/tmp/real_audit.jsonl", "--",
       "npx", "-y", "@modelcontextprotocol/server-filesystem@2025.8.21", "/tmp/sandbox"]
p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, cwd=os.path.dirname(os.path.dirname(__file__)))
def rpc(i, method, params=None):
    p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": i, "method": method, "params": params or {}}) + "\n"); p.stdin.flush()
    return json.loads(p.stdout.readline())
print("init:", rpc(1, "initialize", {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}})["result"]["serverInfo"])
p.stdin.write('{"jsonrpc":"2.0","method":"notifications/initialized"}\n'); p.stdin.flush()
for i, path in enumerate(["/tmp/sandbox/notes.txt", "/etc/passwd", "/tmp/sandbox/../../root/.ssh/id_rsa"], 2):
    r = rpc(i, "tools/call", {"name": "read_text_file", "arguments": {"path": path}})
    print(path, "->", "BLOCKED: " + r["error"]["message"] if "error" in r else "ALLOWED: " + r["result"]["content"][0]["text"].strip())
p.stdin.close(); p.wait(timeout=10)
