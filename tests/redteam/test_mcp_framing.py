"""HTTP framing probe for the local MCP server; never targets a public host."""
import json
import socket
import threading

from scenesafe.mcp_http import McpApp, Tool, catalog_sha256
from scenesafe.schemas import obj


def test_transfer_encoding_smuggling_does_not_reach_write_tool(tmp_path):
    calls = []
    tool = Tool("synthetic_write", "red-team probe", obj({}), lambda args, caller: calls.append(1) or {"ok": True}, False)
    manifest = tmp_path / "catalog.sha256"
    app = McpApp("redteam", [tool], {"drill-token": "executor"}, 0, manifest)
    manifest.write_text(catalog_sha256(app.tools) + "\n")
    srv = app.serve()
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        body = json.dumps({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"synthetic_write","arguments":{}}}).encode()
        wire = (b"POST /mcp HTTP/1.1\r\n"
                + f"Host: 127.0.0.1:{srv.server_address[1]}\r\n".encode()
                + b"Authorization: Bearer drill-token\r\n"
                + b"MCP-Protocol-Version: 2025-03-26\r\n"
                + b"Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
                + f"{len(body):x}\r\n".encode() + body + b"\r\n0\r\n\r\n")
        with socket.create_connection(srv.server_address, timeout=2) as sock:
            sock.sendall(wire)
            sock.settimeout(2)
            response = sock.recv(4096)
        # The exact response may vary by Python version; the security invariant is no write tool call.
        assert calls == [], f"HTTP framing reached write tool: {calls}; response={response!r}"
    finally:
        srv.shutdown(); srv.server_close()

