"""A loopback fake of `barged` for pairing, approval, client-management and presence tests.

It speaks the same documents and checks the same HMAC as the daemon
(`crates/barged/src/server.rs`), but keeps state in memory and lets a test decide
a pending request instead of waiting for an operator. Tests drive it from the
main thread; no sleeps are needed to order it.

With a control socket path it models local approval: unsigned pairing decisions
over TCP are refused 401 (loopback included), `GET /v1/control-socket`
answers loopback callers with the socket path, and that Unix socket serves
only pending/approve/deny under the browser guard (`Origin` refused, `Host`
must be localhost). The default is a legacy daemon with v1 pairing and
unsigned replies. `modern=True` adds v2 commit-reveal and signed responses.
"""

from __future__ import annotations

import http.server
import json
import os
import secrets
import socket
import socketserver
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from barge_plugin import auth, pairing, protocol
from barge_plugin.errors import BargeError


def _now_ms() -> int:
    return int(time.time() * 1000)


class _UnixHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    """HTTP server over a Unix-domain socket path instead of a TCP address."""

    address_family = socket.AF_UNIX
    daemon_threads = True

    def server_bind(self) -> None:
        self.socket.bind(self.server_address)
        self.server_name = "localhost"
        self.server_port = 0


def _is_pair_route(path: str) -> bool:
    if path == "/v1/pair/pending":
        return True
    parts = path.split("/")
    return (
        len(parts) == 5
        and parts[:3] == ["", "v1", "pair"]
        and bool(parts[3])
        and parts[4] in ("approve", "deny")
    )


class _Refusal(Exception):
    """A non-2xx answer with barged's error document shape."""

    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message


class FakeBarged:
    """One in-process `barged` listening on a random loopback port."""

    def __init__(
        self,
        *,
        machine_id: str = "ab" * 16,
        name: str = "PC",
        mac: str = "00:11:22:33:44:ff",
        broadcast: str = "192.0.2.255",
        control_socket_path: Optional[Path] = None,
        modern: bool = False,
    ) -> None:
        self.machine_id = machine_id
        self.name = name
        self.mac = mac
        self.broadcast = broadcast
        self.control_socket_enabled = control_socket_path is not None
        self.pair_v2 = modern
        self.sign_responses = modern
        self.sealing_public_key = "11" * 32
        self.lan_endpoint: Optional[str] = None
        self.run_events: Optional[List[Dict[str, Any]]] = None
        self.pending: Dict[str, Dict[str, Any]] = {}
        self.clients: Dict[str, Dict[str, Any]] = {}
        self.client_keys: Dict[str, bytes] = {}
        self.requests: List[Tuple[str, str, Dict[str, str]]] = []
        self.socket_requests: List[Tuple[str, str, Dict[str, str]]] = []
        self.power_requests: List[Tuple[str, str]] = []
        self.state_status: Optional[int] = None
        # Signed presence requests as (path, body bytes, headers), and the live hold per client.
        self.presence_requests: List[Tuple[str, bytes, Dict[str, str]]] = []
        self.holds: Dict[str, Dict[str, Any]] = {}
        self.presence_status: Optional[int] = None
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), self._handler())
        self._server.daemon_threads = True
        self._server.fake_surface = "tcp"  # type: ignore[attr-defined]
        self._thread = threading.Thread(
            target=lambda: self._server.serve_forever(poll_interval=0.01), daemon=True
        )
        self._socket_server: Optional[_UnixHTTPServer] = None
        self._socket_thread: Optional[threading.Thread] = None
        self._socket_path: Optional[str] = None
        if control_socket_path is not None:
            self._socket_path = str(control_socket_path)
            self._socket_server = _UnixHTTPServer(self._socket_path, self._handler())
            self._socket_server.fake_surface = "unix"  # type: ignore[attr-defined]
            os.chmod(self._socket_path, 0o600)
            socket_server = self._socket_server
            self._socket_thread = threading.Thread(
                target=lambda: socket_server.serve_forever(poll_interval=0.01),
                daemon=True,
            )

    def __enter__(self) -> FakeBarged:
        self._thread.start()
        if self._socket_thread is not None:
            self._socket_thread.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)
        if self._socket_server is not None:
            self._socket_server.shutdown()
            self._socket_server.server_close()
        if self._socket_thread is not None:
            self._socket_thread.join(timeout=5)
        if self._socket_path is not None:
            Path(self._socket_path).unlink(missing_ok=True)

    @property
    def port(self) -> int:
        return int(self._server.server_address[1])

    @property
    def socket_path(self) -> Optional[str]:
        return self._socket_path

    def decide(self, request_id: str, status: str, client_id: str = "") -> None:
        """Force a pending request's outcome (`approved`, `denied`, `expired`)."""
        entry = self.pending[request_id]
        if entry["status"] == "committed" and status == "approved":
            raise ValueError("client has not revealed its pairing key")
        entry["status"] = status
        if status == "approved":
            assigned = client_id or secrets.token_hex(16)
            entry["client_id"] = assigned
            self.clients[assigned] = {
                "id": assigned,
                "name": entry["client_name"],
                "paired_at_unix_ms": _now_ms(),
            }
            self.client_keys[assigned] = entry["derived"].key

    def expire(self, request_id: str) -> None:
        self.decide(request_id, "expired")

    def pending_codes(self) -> Dict[str, str]:
        return {
            request_id: entry["code"]
            for request_id, entry in self.pending.items()
            if entry["status"] == "pending"
        }

    def _handler(self) -> type:
        fake = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *_args: object) -> None:
                pass

            def address_string(self) -> str:
                addr = self.client_address
                return addr[0] if isinstance(addr, tuple) and addr else "localhost"

            def do_GET(self) -> None:
                fake._route(self, "GET")

            def do_POST(self) -> None:
                fake._route(self, "POST")

            def do_DELETE(self) -> None:
                fake._route(self, "DELETE")

        return Handler

    def _route(self, handler: BaseHTTPRequestHandler, method: str) -> None:
        path = handler.path.split("?", 1)[0]
        length = int(handler.headers.get("content-length") or 0)
        body = handler.rfile.read(length) if length else b""
        headers = {key.lower(): value for key, value in handler.headers.items()}
        surface = getattr(handler.server, "fake_surface", "tcp")
        record = self.socket_requests if surface == "unix" else self.requests
        record.append((method, path, headers))
        signature = headers.get(auth.SIGNATURE_HEADER, "")
        key = self.client_keys.get(headers.get(auth.CLIENT_ID_HEADER, "legacy"))
        mac = None
        if self.sign_responses and key is not None and auth.verify_request(
            key, method, handler.path, headers.get(auth.TIMESTAMP_HEADER, ""),
            headers.get(auth.NONCE_HEADER, ""), body, signature,
        ):
            mac = auth.ResponseMac(key, signature)
        try:
            if surface == "unix" or self.control_socket_enabled or self.pair_v2:
                self._refuse_browser(headers)
            if surface == "unix" and not _is_pair_route(path):
                raise _Refusal(404, "not_found", f"{path} is not served on the control socket")
            if path == "/v1/runs/run-1/stream" and self.run_events is not None:
                self._authorize_lan(method, path, headers, body)
                self._answer_stream(handler, self.run_events, mac)
                return
            status, payload = self._answer(method, path, headers, body, surface)
        except _Refusal as exc:
            status, payload = exc.status, self._error(exc.code, exc.message)
        except BargeError as exc:
            status, payload = 400, self._error("bad_request", exc.message)
        encoded = json.dumps(payload).encode("utf-8")
        handler.send_response(status)
        handler.send_header("Content-Type", "application/json")
        handler.send_header("Content-Length", str(len(encoded)))
        handler.send_header("Connection", "close")
        if mac is not None:
            handler.send_header(protocol.RUN_KEEPALIVE_HEADER, "15")
            handler.send_header(auth.RESPONSE_SIGNATURE_HEADER, mac.sign(status, "json/15", encoded))
        handler.end_headers()
        handler.wfile.write(encoded)

    @staticmethod
    def _answer_stream(
        handler: BaseHTTPRequestHandler, events: List[Dict[str, Any]], mac: Optional[auth.ResponseMac],
    ) -> None:
        handler.send_response(200)
        handler.send_header("Content-Type", "application/x-ndjson")
        handler.send_header("Transfer-Encoding", "chunked")
        handler.send_header("Connection", "close")
        if mac is not None:
            handler.send_header(auth.RESPONSE_SIGNATURE_HEADER, mac.sign(200, "run-stream", b""))
        handler.end_headers()
        chunks = []
        for event in events:
            raw = json.dumps(event, separators=(",", ":")).encode("utf-8")
            if mac is not None:
                tag = mac.sign(200, "run-event", raw).encode("ascii")
                raw = raw[:-1] + b',"response_mac":"' + tag + b'"}'
            line = raw + b"\n"
            chunks.append(f"{len(line):x}\r\n".encode("ascii") + line + b"\r\n")
        handler.wfile.write(b"".join(chunks) + b"0\r\n\r\n")

    def _answer(
        self,
        method: str,
        path: str,
        headers: Dict[str, str],
        body: bytes,
        surface: str = "tcp",
    ) -> Tuple[int, Dict[str, Any]]:
        if path == "/v1/control-socket" and method == "GET":
            if surface == "tcp" and self.control_socket_enabled and self._socket_path:
                return 200, {
                    "schema": protocol.CONTROL_SOCKET_SCHEMA,
                    "socket": self._socket_path,
                }
            return 404, self._error("not_found", "/v1/control-socket is not an endpoint")
        if path == "/v1/pair" and method == "POST":
            return self._start_pair(body)
        if path == "/v1/pair/pending" and method == "GET":
            self._authorize_or_localhost(method, path, headers, body, surface)
            return 200, {
                "schema": protocol.PAIR_PENDING_SCHEMA,
                "requests": [
                    {
                        "request_id": request_id,
                        "client_name": entry["client_name"],
                        "code": entry["code"],
                        "created_at_unix_ms": entry["created_at_unix_ms"],
                        "expires_at_unix_ms": entry["expires_at_unix_ms"],
                    }
                    for request_id, entry in self.pending.items()
                    if entry["status"] == "pending"
                ],
            }
        if path.startswith("/v1/pair/"):
            rest = path[len("/v1/pair/") :]
            if rest.endswith("/reveal") and method == "POST" and self.pair_v2:
                return self._reveal(rest[: -len("/reveal")], body)
            if rest.endswith("/approve") and method == "POST":
                self._authorize_or_localhost(method, path, headers, body, surface)
                return self._decide(rest[: -len("/approve")], approve=True)
            if rest.endswith("/deny") and method == "POST":
                self._authorize_or_localhost(method, path, headers, body, surface)
                return self._decide(rest[: -len("/deny")], approve=False)
            if method == "GET":
                return self._pair_status(rest)
        if path == "/v1/state" and method == "GET":
            self._authorize_lan(method, path, headers, body)
            if self.state_status is not None:
                return self.state_status, self._error("internal", "state failed")
            return 200, self._state_document()
        if path in ("/v1/presence/hold", "/v1/presence/release") and method == "POST":
            self._authorize_lan(method, path, headers, body)
            self.presence_requests.append((path, body, headers))
            if self.presence_status is not None:
                return self.presence_status, self._error("internal", "presence failed")
            return 200, self._presence(path, headers, json.loads(body))
        if path == "/v1/clients" and method == "GET":
            self._authorize_lan(method, path, headers, body)
            return 200, {
                "schema": protocol.CLIENTS_SCHEMA,
                "clients": list(self.clients.values()),
            }
        if path.startswith("/v1/clients/") and method == "DELETE":
            self._authorize_lan(method, path, headers, body)
            client_id = path[len("/v1/clients/") :]
            if client_id not in self.clients:
                return 404, self._error("not_found", "client is not paired")
            del self.clients[client_id]
            self.client_keys.pop(client_id, None)
            return 200, {"schema": protocol.CLIENT_REVOKED_SCHEMA, "client_id": client_id}
        return 404, self._error("not_found", f"{path} is not an endpoint")

    def _start_pair(self, body: bytes) -> Tuple[int, Dict[str, Any]]:
        document = json.loads(body)
        v2 = document["schema"] == protocol.PAIR_COMMIT_SCHEMA
        if v2 and not self.pair_v2:
            raise _Refusal(
                400, "bad_request",
                "the request body is not a valid document: unknown field `commitment`, "
                "expected one of `schema`, `client_name`, `public_key` at line 1 column 69",
            )
        daemon_keys = pairing.PairingKeyPair.generate()
        request_id = f"req-{len(self.pending) + 1}"
        entry = {
            "request_id": request_id,
            "client_name": document["client_name"],
            "client_id": "",
            "created_at_unix_ms": _now_ms(),
            "expires_at_unix_ms": _now_ms() + 120_000,
        }
        if v2:
            assert set(document) == {"schema", "client_name", "commitment"}
            assert auth.decode_lowercase_hex(document["commitment"], 32) is not None
            entry.update(status="committed", commitment=document["commitment"], keys=daemon_keys)
        else:
            assert document["schema"] == protocol.PAIR_REQUEST_SCHEMA
            client_public = pairing.parse_public_key(document["public_key"])
            derived = daemon_keys.derive(client_public, "daemon")
            entry.update(
                status="pending", code=derived.code, derived=derived, client_public=client_public,
            )
        self.pending[request_id] = entry
        return 202, {
            "schema": protocol.PAIR_COMMIT_RESPONSE_SCHEMA if v2 else protocol.PAIR_RESPONSE_SCHEMA,
            "request_id": request_id,
            "public_key": daemon_keys.public_key_hex(),
            "expires_at_unix_ms": self.pending[request_id]["expires_at_unix_ms"],
        }

    def _reveal(self, request_id: str, body: bytes) -> Tuple[int, Dict[str, Any]]:
        document = json.loads(body)
        assert set(document) == {"schema", "public_key"}
        assert document["schema"] == protocol.PAIR_REVEAL_SCHEMA
        entry = self.pending.get(request_id)
        if entry is None:
            return 404, self._error("not_found", "unknown pairing request")
        public_key = pairing.parse_public_key(document["public_key"])
        if (
            entry["status"] != "committed"
            or pairing.pairing_commitment(public_key) != entry["commitment"]
        ):
            return 400, self._error("invalid_reveal", "pairing key reveal does not match commitment")
        derived = entry.pop("keys").derive_v2(public_key, "daemon")
        entry.update(status="pending", code=derived.code, derived=derived, client_public=public_key)
        return self._pair_status(request_id)

    def _pair_status(self, request_id: str) -> Tuple[int, Dict[str, Any]]:
        entry = self.pending.get(request_id)
        if entry is None:
            return 404, self._error("not_found", "unknown pairing request")
        document: Dict[str, Any] = {
            "schema": protocol.PAIR_STATUS_SCHEMA,
            "request_id": request_id,
            "status": "pending" if entry["status"] == "committed" else entry["status"],
        }
        if entry["status"] == "approved":
            document["client_id"] = entry["client_id"]
        return 200, document

    def _decide(self, request_id: str, *, approve: bool) -> Tuple[int, Dict[str, Any]]:
        entry = self.pending.get(request_id)
        if entry is None:
            return 404, self._error("not_found", "unknown pairing request")
        if entry["status"] == "committed" and approve:
            return 409, self._error("awaiting_reveal", "client has not revealed its pairing key")
        if entry["status"] not in ("pending", "committed"):
            return 409, self._error("already_decided", "pairing request was already decided")
        if approve:
            self.decide(request_id, "approved")
            return 200, {
                "schema": protocol.PAIR_APPROVED_SCHEMA,
                "request_id": request_id,
                "client": self.clients[entry["client_id"]],
            }
        self.decide(request_id, "denied")
        return 200, {"schema": protocol.PAIR_DENIED_SCHEMA, "request_id": request_id}

    def _presence(
        self, path: str, headers: Dict[str, str], document: Dict[str, Any]
    ) -> Dict[str, Any]:
        client_id = headers.get(auth.CLIENT_ID_HEADER, "legacy")
        if path == "/v1/presence/release":
            if document != {}:
                raise _Refusal(400, "bad_request", "release takes an empty object")
            self.holds.pop(client_id, None)
            return {"schema": protocol.PRESENCE_RESULT_SCHEMA, "until_unix_ms": None}
        if set(document) != {"ttl_s", "reason"}:
            raise _Refusal(400, "bad_request", "unknown or missing field")
        if not 30 <= document["ttl_s"] <= 900:
            raise _Refusal(400, "bad_request", "ttl_s must be between 30 and 900")
        until = _now_ms() + document["ttl_s"] * 1000
        self.holds[client_id] = {"until_unix_ms": until, "reason": document["reason"]}
        return {"schema": protocol.PRESENCE_RESULT_SCHEMA, "until_unix_ms": until}

    def _state_document(self) -> Dict[str, Any]:
        state = {
            "schema": protocol.STATE_SCHEMA,
            "power": "awake",
            "observed_at_unix_ms": _now_ms(),
            "machine_id": self.machine_id,
            "mac": self.mac,
            "broadcast": self.broadcast,
        }
        if self.pair_v2:
            state["sealing_public_key"] = self.sealing_public_key
            state["lan_endpoint"] = self.lan_endpoint or f"127.0.0.1:{self.port}"
        return state

    @staticmethod
    def _refuse_browser(headers: Dict[str, str]) -> None:
        """The daemon's browser guard: no `Origin`, and `Host` must be its own."""
        if "origin" in headers:
            raise _Refusal(403, "not_authorized", "browser requests are not accepted")
        host = headers.get("host", "")
        if host.startswith("["):
            name = host.split("]", 1)[0].lstrip("[")
        else:
            name = host.split(":", 1)[0]
        if name.lower() not in ("localhost", "127.0.0.1", "::1"):
            raise _Refusal(
                403,
                "not_authorized",
                f"Host {host!r} is not one of this machine's names or addresses",
            )

    def _authorize_or_localhost(
        self,
        method: str,
        path: str,
        headers: Dict[str, str],
        body: bytes,
        surface: str = "tcp",
    ) -> None:
        if auth.SIGNATURE_HEADER not in headers:
            if surface == "tcp" and (self.control_socket_enabled or self.pair_v2):
                raise _Refusal(
                    401,
                    "unauthorized",
                    "pairing decisions need a paired client or the control socket",
                )
            return  # legacy loopback, or the peer-checked control socket
        self._authorize_lan(method, path, headers, body)

    def _authorize_lan(
        self,
        method: str,
        path: str,
        headers: Dict[str, str],
        body: bytes,
    ) -> None:
        client_id = headers.get(auth.CLIENT_ID_HEADER, "legacy")
        key = self.client_keys.get(client_id)
        if key is None:
            raise _Refusal(401, "unauthorized", "unknown client")
        verified = auth.verify_request(
            key,
            method,
            path,
            headers.get(auth.TIMESTAMP_HEADER, ""),
            headers.get(auth.NONCE_HEADER, ""),
            body,
            headers.get(auth.SIGNATURE_HEADER, ""),
        )
        if not verified:
            raise _Refusal(401, "unauthorized", "bad signature")

    @staticmethod
    def _error(code: str, message: str) -> Dict[str, Any]:
        return {"schema": protocol.DAEMON_ERROR_SCHEMA, "error": code, "message": message}
