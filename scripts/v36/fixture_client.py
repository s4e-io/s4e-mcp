"""Tiny MCP client for the fixture server (tools/list, tools/call)."""
import json
import re
import urllib.request


class Fixture:
    def __init__(self, port):
        self.url = f"http://127.0.0.1:{port}/mcp"
        self.h = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream", "S4E-API-Token": "fixture-local-token"}
        r = self._post({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "v36", "version": "1"}}}, raw=True)
        self.h["Mcp-Session-Id"] = r.headers.get("Mcp-Session-Id", "")
        self._post({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def _post(self, body, raw=False):
        resp = urllib.request.urlopen(urllib.request.Request(self.url, json.dumps(body).encode(), self.h), timeout=120)
        if raw:
            return resp
        txt = resp.read().decode()
        m = re.search(r"data: (\{.*\})", txt)
        return json.loads(m.group(1) if m else txt) if txt.strip() else {}

    def tools(self):
        return self._post({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})["result"]["tools"]

    def call(self, name, args):
        d = self._post({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": name, "arguments": args}})
        res = d.get("result", {})
        text = "".join(c.get("text", "") for c in res.get("content", []) if c.get("type") == "text")
        err = d.get("error")
        return {"is_error": bool(res.get("isError")) or bool(err), "text": text or json.dumps(err or {})}
