#!/usr/bin/env python3
"""Guest-side HTTPS publisher for the blocklist feed test: serves one file.

Usage: listd.py PORT CERT KEY FILE. It prints the User-Agent of every request, so the
test can count how often the daemon downloaded the list.
"""

import ssl
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        print(self.headers.get("User-Agent"), flush=True)
        body = Path(sys.argv[4]).read_bytes()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    srv = HTTPServer(("127.0.0.1", int(sys.argv[1])), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(sys.argv[2], sys.argv[3])
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    srv.serve_forever()
