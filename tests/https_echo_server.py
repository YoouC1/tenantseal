#!/usr/bin/env python3
"""Tiny TLS 1.3 echo server used by phase2_integration.sh to verify HTTPS transport."""
import json, ssl, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, fmt, *args):
        pass
    def do_GET(self):
        body = json.dumps({
            "ok": True,
            "path": self.path,
            "host_header": self.headers.get("Host", ""),
            "cookie": self.headers.get("Cookie", ""),
            "auth": self.headers.get("Authorization", ""),
            "custom": self.headers.get("X-Tenantseal-Test", ""),
        }).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

port, cert, key = int(sys.argv[1]), sys.argv[2], sys.argv[3]
srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.minimum_version = ssl.TLSVersion.TLSv1_3
ctx.load_cert_chain(cert, key)
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
print(f"https echo listening on {port}", flush=True)
srv.serve_forever()
