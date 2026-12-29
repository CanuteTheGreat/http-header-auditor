#!/usr/bin/env python3
"""Fixtures for ci/conformance.py (docs/CLI-STANDARD.md E8): prints one JSON line with the cases and env, then waits for
stdin to close. A throwaway CA (openssl CLI) and a local HTTPS server on an unprivileged port, trusted through
SSL_CERT_FILE; no real third-party host is contacted."""
import json
import os
import shutil
import ssl
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

GOOD = [("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload"),
        ("X-Content-Type-Options", "nosniff"), ("X-Frame-Options", "DENY"),
        ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
        ("Referrer-Policy", "strict-origin-when-cross-origin"), ("Permissions-Policy", "camera=()")]


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def version_string(self):
        return "nginx"

    def do_GET(self):
        body = b"<html><body>fixture</body></html>"
        self.send_response(200)
        for k, v in (GOOD if self.path == "/good" else []):
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def openssl(*args):
    subprocess.run(["openssl"] + list(args), check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)


work = sys.argv[1]
os.makedirs(work, exist_ok=True)
ca, ca_key, key, csr, crt, ext = (os.path.join(work, n) for n in ("ca.pem", "ca.key", "srv.key", "srv.csr", "srv.crt", "srv.ext"))
openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", ca_key, "-out", ca, "-days", "2",
        "-subj", "/CN=fixture CA", "-addext", "keyUsage=critical,keyCertSign,cRLSign")
with open(ext, "w") as f:
    f.write("subjectAltName=DNS:localhost,IP:127.0.0.1\nbasicConstraints=CA:FALSE\n"
            "keyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n"
            "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n")
openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", csr, "-subj", "/CN=localhost")
openssl("x509", "-req", "-in", csr, "-CA", ca, "-CAkey", ca_key, "-CAcreateserial", "-days", "2", "-out", crt,
        "-extfile", ext)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(crt, key)
server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
server.socket = ctx.wrap_socket(server.socket, server_side=True)
threading.Thread(target=server.serve_forever, daemon=True).start()
base = "https://localhost:%d" % server.server_address[1]
cases = {
    "clean": {"args": [base + "/good"]},
    "findings": {"args": [base + "/bare"]},
    "bad_input": {"args": ["--timeout", "0", base + "/good"]},
    "unreachable": {"args": ["https://127.0.0.1:9/"]},
}
print(json.dumps({"cases": cases, "env": {"SSL_CERT_FILE": ca}}), flush=True)
sys.stdin.read()
server.shutdown()
server.server_close()
shutil.rmtree(work, ignore_errors=True)
