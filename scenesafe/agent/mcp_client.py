"""Minimal MCP (streamable-HTTP, JSON response) client used by the offline agent harness and drills.
Records every request/response in a transcript (bearer tokens are never recorded)."""
import http.client
import json
import time
import urllib.parse

from .. import config, gate2


class McpError(Exception):
    pass


class McpClient:
    def __init__(self, url, token, name, transcript=None, timeout=30):
        u = urllib.parse.urlparse(url)
        self.host, self.port, self.path = u.hostname, u.port, u.path or "/mcp"
        self.token, self.name, self.timeout = token, name, timeout
        self.transcript = transcript if transcript is not None else []
        self.version = None
        self._id = 0
        self.tools = {}

    def _post(self, body, with_version=True, extra_headers=None):
        h = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
             "Authorization": f"Bearer {self.token}"}
        if with_version and self.version:
            h["MCP-Protocol-Version"] = self.version
        h.update(extra_headers or {})
        c = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)
        try:
            c.request("POST", self.path, json.dumps(body), h)
            r = c.getresponse()
            raw = r.read()
            status = r.status
        finally:
            c.close()
        data = json.loads(raw) if raw else None
        entry = {"ts": time.time(), "server": self.name, "request": body, "http_status": status,
                 "response": data}
        if extra_headers:
            entry["sensitive_headers_sent"] = sorted(extra_headers)
        self.transcript.append(entry)
        return status, data

    def initialize(self):
        self._id += 1
        s, d = self._post({"jsonrpc": "2.0", "id": self._id, "method": "initialize", "params": {
            "protocolVersion": config.SUPPORTED_MCP_VERSIONS[0], "capabilities": {},
            "clientInfo": {"name": "scenesafe-harness", "version": "1"}}}, with_version=False)
        if s != 200 or "result" not in d:
            raise McpError(f"initialize failed: HTTP {s} {d}")
        self.version = d["result"]["protocolVersion"]
        self._post({"jsonrpc": "2.0", "method": "notifications/initialized"})
        self._id += 1
        s, d = self._post({"jsonrpc": "2.0", "id": self._id, "method": "tools/list"})
        if s != 200 or "result" not in d:
            raise McpError(f"tools/list failed: HTTP {s} {d}")
        self.tools = {t["name"]: t for t in d["result"]["tools"]}
        return self

    def call(self, name, arguments, gate2_approval=None):
        if gate2_approval is not None and name != "execute_plan":
            raise ValueError("Gate 2 approval is only valid for execute_plan")
        self._id += 1
        headers = None
        if gate2_approval:
            headers = {gate2.HEADER: gate2_approval}
        s, d = self._post({"jsonrpc": "2.0", "id": self._id, "method": "tools/call",
                           "params": {"name": name, "arguments": arguments}}, extra_headers=headers)
        if s != 200:
            raise McpError(f"HTTP {s}: {d}")
        if "error" in d:
            return {"ok": False, "error": d["error"]["message"]}
        return json.loads(d["result"]["content"][0]["text"])

    def is_write(self, name):
        return not self.tools[name]["annotations"].get("readOnlyHint", False)
