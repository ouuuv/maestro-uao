"""Tiny MCP stdio server used by the tests (tools: add, echo, fail)."""
import json
import sys

TOOLS = [
    {"name": "add", "description": "add two numbers",
     "inputSchema": {"type": "object", "required": ["a", "b"],
                     "properties": {"a": {"type": "number"}, "b": {"type": "number"}}}},
    {"name": "echo", "description": "echo text", "inputSchema": {"type": "object"}},
    {"name": "fail", "description": "always errors", "inputSchema": {"type": "object"}},
]

for line in sys.stdin:
    msg = json.loads(line)
    if "id" not in msg:
        continue
    m, p = msg["method"], msg.get("params", {})
    if m == "initialize":
        res = {"protocolVersion": p["protocolVersion"], "capabilities": {"tools": {}},
               "serverInfo": {"name": "test-mcp", "version": "1.0"}}
    elif m == "tools/list":
        res = {"tools": TOOLS}
    elif m == "tools/call":
        a = p.get("arguments", {})
        if p["name"] == "add":
            res = {"content": [{"type": "text", "text": str(a["a"] + a["b"])}],
                   "structuredContent": {"sum": a["a"] + a["b"]}}
        elif p["name"] == "echo":
            res = {"content": [{"type": "text", "text": a.get("text", "")}]}
        else:
            res = {"content": [{"type": "text", "text": "boom"}], "isError": True}
    else:
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": msg["id"],
                                     "error": {"code": -32601, "message": "no method"}}) + "\n")
        sys.stdout.flush()
        continue
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": res}) + "\n")
    sys.stdout.flush()
