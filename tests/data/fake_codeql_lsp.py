#!/usr/bin/env python3
"""A scripted stand-in for `codeql execute language-server`, for testing the MCP client's cache.

Speaks LSP over stdio. Opening Probe.ql publishes an error for it. Opening or
changing Helper.qll publishes an empty list for Probe.ql (the repair), then,
3 s later, a fresh warning for Probe.ql. Every request gets a null result.
"""

import json
import sys
import threading
import time

out_lock = threading.Lock()
probe_uri = None


def send(obj):
    body = json.dumps(obj).encode()
    with out_lock:
        sys.stdout.buffer.write(b"Content-Length: %d\r\n\r\n" % len(body) + body)
        sys.stdout.buffer.flush()


def publish(uri, diagnostics):
    send({"jsonrpc": "2.0", "method": "textDocument/publishDiagnostics",
          "params": {"uri": uri, "diagnostics": diagnostics}})


def diag(message, severity):
    return {"range": {"start": {"line": 1, "character": 6}, "end": {"line": 1, "character": 10}},
            "severity": severity, "message": message}


def read():
    headers = {}
    while True:
        line = sys.stdin.buffer.readline()
        if not line:
            sys.exit(0)
        if line in (b"\r\n", b"\n"):
            break
        key, _, value = line.decode().partition(":")
        headers[key.strip().lower()] = value.strip()
    return json.loads(sys.stdin.buffer.read(int(headers["content-length"])))


while True:
    msg = read()
    method, params = msg.get("method"), msg.get("params") or {}
    if "id" in msg and method is not None:
        send({"jsonrpc": "2.0", "id": msg["id"], "result": {"capabilities": {}} if method == "initialize" else None})
        if method == "shutdown":
            continue
    if method == "exit":
        sys.exit(0)
    uri = (params.get("textDocument") or {}).get("uri", "")
    if method in ("textDocument/didOpen", "textDocument/didChange"):
        if uri.endswith("Probe.ql"):
            probe_uri = uri
            publish(uri, [diag("could not resolve predicate gate/0", 1)])
        elif uri.endswith("Helper.qll") and probe_uri:
            publish(probe_uri, [])
            threading.Timer(3.0, publish, (probe_uri, [diag("fresh after repair", 2)])).start()
