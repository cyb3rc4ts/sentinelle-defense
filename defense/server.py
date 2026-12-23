"""Receives batches from the agents and tells them what to block."""
import json
import socket
import sqlite3
import ssl
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .protocol import sign, verify

BODY_MAX = 1_000_000
CONNECTIONS_MAX = 100
DEADLINE = 30  # seconds for a whole request, however slowly it trickles in


class Server(ThreadingHTTPServer):
    """One thread per connection, but neither unlimited nor forever."""

    def __init__(self, address, handler, cert=None, tls_key=None, maximum=CONNECTIONS_MAX):
        if ":" in address[0]:
            self.address_family = socket.AF_INET6
        if not cert and address[0] not in ("127.0.0.1", "::1"):
            raise ValueError("TLS is mandatory beyond the local machine")
        context = None
        if cert:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(cert, tls_key)
        self.slots = threading.BoundedSemaphore(maximum)
        self.secure = bool(cert)
        super().__init__(address, handler)
        if context:
            # the handshake happens in the client's thread, so it cannot stall the others
            self.socket = context.wrap_socket(self.socket, server_side=True,
                                              do_handshake_on_connect=False)

    def process_request(self, request, client_address):
        # full: hang up, the agent will try again
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except RuntimeError:  # could not start the thread
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        timer = threading.Timer(DEADLINE, self._abort, [request])
        timer.daemon = True
        timer.start()
        try:
            super().process_request_thread(request, client_address)
        finally:
            timer.cancel()
            self.slots.release()

    @staticmethod
    def _abort(request):
        try:
            # below the TLS layer, which does not like being touched from another thread
            socket.socket.shutdown(request, socket.SHUT_RDWR)
        except OSError:
            pass

    def handle_error(self, request, client_address):
        # scanners break handshakes all day long: one line is plenty
        print(f"connection from {client_address[0]}: {sys.exc_info()[1]}", file=sys.stderr)


class Handler(BaseHTTPRequestHandler):
    timeout = 10
    server_version, sys_version = "sentinelle", ""

    def log_request(self, code="-", size="-"):
        if int(code) >= 400:  # every agent calls every 10 s: only log problems
            super().log_request(code, size)

    def reply(self, status, body=b"", headers=()):
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)


def create_server(address, store, keys, cert=None, tls_key=None, maximum=CONNECTIONS_MAX):

    class Api(Handler):
        def do_POST(self):
            try:
                status, body, signature = self.handle_api()
            except (ValueError, KeyError, TypeError):
                status, body, signature = 400, b"", ""
            except sqlite3.Error as error:  # disk full, database busy...
                print(f"database: {error}", file=sys.stderr)
                status, body, signature = 503, b"", ""
            self.reply(status, body, [("X-Signature", signature)])

        def handle_api(self):
            size = int(self.headers.get("Content-Length", ""))
            if self.path not in ("/v1/batches", "/v1/blocks") or not 0 < size <= BODY_MAX:
                return 400, b"", ""
            body = self.rfile.read(size)
            machine = self.headers.get("X-Machine", "")
            received = self.headers.get("X-Signature", "")
            key = keys.get(machine)  # once: the file may be reloaded meanwhile
            if not verify(key, machine, self.path,
                          self.headers.get("X-Date", ""), body, received):
                return 401, b"", ""
            store.saw_machine(machine)
            if self.path == "/v1/blocks":
                answer = json.dumps(store.blocks()).encode()
                return 200, answer, sign(key, "response", received, body=answer)
            data = json.loads(body)
            lines, batch = data["lines"], str(data["batch"])
            if not isinstance(lines, list) or not all(isinstance(line, str) for line in lines):
                return 400, b"", ""
            store.add_batch(machine, batch, lines)
            return 200, b"", ""

    return Server(address, Api, cert, tls_key, maximum)
