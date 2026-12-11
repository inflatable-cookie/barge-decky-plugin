"""Approving pair requests on the PC itself, over localhost.

A current barged refuses unsigned pairing decisions over TCP, even from
loopback, so local approval goes through its control socket (found via
`GET /v1/control-socket` on the loopback candidates). An older daemon has no
such route, and the plugin keeps the previous unsigned-loopback behaviour
against it.
"""

from __future__ import annotations

import asyncio
import http.client
import json
from pathlib import Path
from typing import Any, Dict, Tuple

import pytest

from barge_plugin import mdns, pairing, protocol
from barge_plugin.config import ConfigStore
from barge_plugin.errors import BargeError
from barge_plugin.service import BargeService
from barge_plugin.transport import DaemonClient, UnixSocketHttpTransport
from fake_daemon import FakeBarged
from support import FakeBrowser, NullTransport, ShortTimeoutTransport


@pytest.fixture
def control_socket_path(tmp_path_factory: pytest.TempPathFactory) -> Path:
    # AF_UNIX limits path length. Avoid the long per-test directory name.
    return tmp_path_factory.mktemp("u") / "s"


def request_pairing(fake: FakeBarged, client_name: str) -> Tuple[pairing.PairingKeyPair, Dict[str, Any]]:
    """Ask the fake daemon to create a pending request, as a Deck would."""
    keys = pairing.PairingKeyPair.generate()
    conn = http.client.HTTPConnection("127.0.0.1", fake.port, timeout=5)
    try:
        conn.request(
            "POST",
            "/v1/pair",
            body=protocol.encode_pair_request(client_name, keys.public_key_hex()),
            headers={"content-type": "application/json"},
        )
        response = conn.getresponse()
        return keys, json.loads(response.read())
    finally:
        conn.close()


def discovered(fake: FakeBarged) -> mdns.DiscoveredMachine:
    return mdns.DiscoveredMachine(
        id=fake.machine_id,
        name=fake.name,
        mode="lan",
        protocol_version="1",
        address="127.0.0.1",
        port=fake.port,
    )


def build_service(
    settings: Path,
    browser: FakeBrowser,
    *,
    with_local_daemon: bool = True,
) -> BargeService:
    local = ShortTimeoutTransport() if with_local_daemon else NullTransport()
    return BargeService(
        ConfigStore(settings),
        transport=NullTransport(),  # type: ignore[arg-type]
        local_transport=local,  # type: ignore[arg-type]
        browser=browser,
        browse_timeout_s=0.05,
    )


def assert_no_origin(fake: FakeBarged) -> None:
    """No request on either surface ever carries an `Origin` header."""
    for _method, _path, headers in fake.requests + fake.socket_requests:
        assert "origin" not in headers


def tcp_unsigned_pending_status(fake: FakeBarged) -> int:
    """Status of an unsigned `GET /v1/pair/pending` over TCP, as a stranger sees it."""
    conn = http.client.HTTPConnection("127.0.0.1", fake.port, timeout=5)
    try:
        conn.request("GET", "/v1/pair/pending")
        response = conn.getresponse()
        response.read()
        return response.status
    finally:
        conn.close()


def test_pending_requests_appear_on_the_pc_without_being_paired(tmp_path: Path) -> None:
    async def scenario() -> None:
        with FakeBarged() as fake:
            _keys, started = request_pairing(fake, "Steam Deck")
            browser = FakeBrowser()
            browser.machines = [discovered(fake)]
            svc = build_service(tmp_path / "settings", browser)

            snap = await svc.discover()
            this_pc = snap["state"]["this_pc"]

            assert this_pc["available"] is True
            assert this_pc["port"] == fake.port
            assert this_pc["pending"] == [
                {
                    "request_id": started["request_id"],
                    "client_name": "Steam Deck",
                    "code": fake.pending_codes()[started["request_id"]],
                    "created_at_unix_ms": fake.pending[started["request_id"]][
                        "created_at_unix_ms"
                    ],
                    "expires_at_unix_ms": fake.pending[started["request_id"]][
                        "expires_at_unix_ms"
                    ],
                }
            ]
            # Approval needs no configured machine and no stored key.
            assert snap["state"]["machines"] == []

    asyncio.run(scenario())


def test_approve_on_the_pc_clears_the_request_and_unlocks_the_deck(tmp_path: Path) -> None:
    async def scenario() -> None:
        with FakeBarged() as fake:
            keys, started = request_pairing(fake, "Steam Deck")
            request_id = started["request_id"]
            browser = FakeBrowser()
            browser.machines = [discovered(fake)]
            svc = build_service(tmp_path / "settings", browser)
            await svc.discover()

            approved = await svc.approve_pair(request_id)

            assert approved["ok"] is True
            assert approved["approved"] is True
            assert approved["client_name"] == "Steam Deck"
            assert approved["state"]["this_pc"]["pending"] == []
            assert fake.pending[request_id]["status"] == "approved"
            # The Deck's own status poll now sees the approval and gets a key.
            deck = protocol.decode_pair_status(
                json.dumps(
                    {
                        "schema": protocol.PAIR_STATUS_SCHEMA,
                        "request_id": request_id,
                        "status": "approved",
                        "client_id": fake.pending[request_id]["client_id"],
                    }
                ).encode()
            )
            assert deck.status == "approved"
            assert keys.public_key_hex() == fake.pending[request_id]["client_public"].hex()
            approve_calls = [
                headers
                for method, path, headers in fake.requests
                if method == "POST" and path == f"/v1/pair/{request_id}/approve"
            ]
            assert approve_calls
            assert "x-barge-signature" not in approve_calls[-1]
            assert_no_origin(fake)

    asyncio.run(scenario())


def test_deny_on_the_pc_is_reported_back(tmp_path: Path) -> None:
    async def scenario() -> None:
        with FakeBarged() as fake:
            _keys, started = request_pairing(fake, "Living room laptop")
            request_id = started["request_id"]
            browser = FakeBrowser()
            browser.machines = [discovered(fake)]
            svc = build_service(tmp_path / "settings", browser)
            await svc.discover()

            denied = await svc.deny_pair(request_id)

            assert denied["ok"] is True
            assert denied["approved"] is False
            assert denied["state"]["this_pc"]["pending"] == []
            assert fake.pending[request_id]["status"] == "denied"

            unknown = await svc.deny_pair("req-99")
            assert unknown["ok"] is False
            assert "unknown pairing request" in unknown["error"]

    asyncio.run(scenario())


def test_a_second_request_appears_on_the_next_poll(tmp_path: Path) -> None:
    async def scenario() -> None:
        with FakeBarged() as fake:
            browser = FakeBrowser()
            browser.machines = [discovered(fake)]
            svc = build_service(tmp_path / "settings", browser)
            await svc.discover()
            assert svc.snapshot()["this_pc"]["pending"] == []

            _keys, started = request_pairing(fake, "Steam Deck")
            snap = await svc.poll_once()

            assert [item["request_id"] for item in snap["this_pc"]["pending"]] == [
                started["request_id"]
            ]

    asyncio.run(scenario())


def test_without_a_local_daemon_approval_reports_unreachable(tmp_path: Path) -> None:
    async def scenario() -> None:
        with FakeBarged() as fake:
            _keys, started = request_pairing(fake, "Steam Deck")
            browser = FakeBrowser()
            browser.machines = [discovered(fake)]
            svc = build_service(tmp_path / "settings", browser, with_local_daemon=False)

            snap = await svc.discover()
            assert snap["state"]["this_pc"] == {"available": False, "port": 0, "pending": []}

            result = await svc.approve_pair(started["request_id"])
            assert result["ok"] is False
            assert "no barged answered on localhost" in result["error"]
            assert fake.pending[started["request_id"]]["status"] == "pending"

    asyncio.run(scenario())


def test_malformed_request_id_is_refused_before_any_call(tmp_path: Path) -> None:
    async def scenario() -> None:
        with FakeBarged() as fake:
            browser = FakeBrowser()
            browser.machines = [discovered(fake)]
            svc = build_service(tmp_path / "settings", browser)
            await svc.discover()

            result = await svc.approve_pair("../state")

            assert result["ok"] is False
            assert "request_id" in result["error"]

    asyncio.run(scenario())


def test_v2_local_approval_on_the_control_socket_requires_reveal(
    tmp_path: Path, control_socket_path: Path,
) -> None:
    async def scenario() -> None:
        with FakeBarged(control_socket_path=control_socket_path, modern=True) as fake:
            assert fake.socket_path is not None
            deck = DaemonClient.for_lan_unauthenticated("127.0.0.1", fake.port)
            keys = pairing.PairingKeyPair.generate()
            started = deck.commit_pair("Steam Deck", pairing.pairing_commitment(keys.public_key))
            assert started is not None
            request_id = started.request_id
            browser = FakeBrowser()
            browser.machines = [discovered(fake)]
            svc = build_service(tmp_path / "settings", browser)

            snap = await svc.discover()
            this_pc = snap["state"]["this_pc"]

            assert this_pc["available"] is True
            assert this_pc["port"] == fake.port
            assert this_pc["pending"] == []
            refused = await svc.approve_pair(request_id)
            assert refused["ok"] is False
            assert "has not revealed" in refused["error"]
            assert not fake.client_keys
            await asyncio.to_thread(deck.reveal_pair, request_id, keys.public_key_hex())
            this_pc = (await svc.poll_once())["this_pc"]
            assert [item["request_id"] for item in this_pc["pending"]] == [request_id]
            # The socket path came from the loopback control-socket route, and
            # pending was read over the socket with Host: localhost, no auth.
            assert any(
                method == "GET" and path == "/v1/control-socket"
                for method, path, _headers in fake.requests
            )
            socket_pending = [
                headers
                for method, path, headers in fake.socket_requests
                if method == "GET" and path == "/v1/pair/pending"
            ]
            assert socket_pending
            assert socket_pending[-1].get("host") == "localhost"
            assert "x-barge-signature" not in socket_pending[-1]

            approved = await svc.approve_pair(request_id)

            assert approved["ok"] is True
            assert approved["approved"] is True
            assert approved["client_name"] == "Steam Deck"
            assert approved["state"]["this_pc"]["pending"] == []
            assert fake.pending[request_id]["status"] == "approved"
            socket_approves = [
                headers
                for method, path, headers in fake.socket_requests
                if method == "POST" and path == f"/v1/pair/{request_id}/approve"
            ]
            assert socket_approves
            assert socket_approves[-1].get("host") == "localhost"
            assert "x-barge-signature" not in socket_approves[-1]
            assert_no_origin(fake)

    asyncio.run(scenario())


def test_a_401_on_tcp_falls_back_to_the_control_socket(
    tmp_path: Path, control_socket_path: Path,
) -> None:
    async def scenario() -> None:
        with FakeBarged(control_socket_path=control_socket_path) as fake:
            _keys, started = request_pairing(fake, "Living room laptop")
            request_id = started["request_id"]
            # A current daemon refuses the unsigned loopback TCP read outright.
            assert tcp_unsigned_pending_status(fake) == 401

            browser = FakeBrowser()
            browser.machines = [discovered(fake)]
            svc = build_service(tmp_path / "settings", browser)

            snap = await svc.discover()
            assert [item["request_id"] for item in snap["state"]["this_pc"]["pending"]] == [
                request_id
            ]

            denied = await svc.deny_pair(request_id)
            assert denied["ok"] is True
            assert denied["approved"] is False
            assert fake.pending[request_id]["status"] == "denied"
            assert any(
                method == "POST" and path == f"/v1/pair/{request_id}/deny"
                for method, path, _headers in fake.socket_requests
            )
            # The decision never went over TCP, where it would be refused.
            assert not any(
                method == "POST" and "/deny" in path
                for method, path, _headers in fake.requests
            )
            assert_no_origin(fake)

    asyncio.run(scenario())


def test_an_old_daemon_without_a_control_socket_keeps_loopback_approval(
    tmp_path: Path,
) -> None:
    async def scenario() -> None:
        with FakeBarged() as fake:
            assert fake.socket_path is None
            _keys, started = request_pairing(fake, "Steam Deck")
            request_id = started["request_id"]
            browser = FakeBrowser()
            browser.machines = [discovered(fake)]
            svc = build_service(tmp_path / "settings", browser)

            snap = await svc.discover()
            assert [item["request_id"] for item in snap["state"]["this_pc"]["pending"]] == [
                request_id
            ]

            approved = await svc.approve_pair(request_id)
            assert approved["ok"] is True
            assert fake.pending[request_id]["status"] == "approved"
            # Asked for the socket, got the old daemon's 404, and carried on
            # over unsigned loopback TCP without ever touching a Unix socket.
            assert any(
                path == "/v1/control-socket" for _m, path, _h in fake.requests
            )
            assert fake.socket_requests == []
            assert any(
                method == "POST" and path == f"/v1/pair/{request_id}/approve"
                for method, path, _headers in fake.requests
            )
            assert_no_origin(fake)

    asyncio.run(scenario())


def test_the_socket_transport_never_sends_origin_and_forces_localhost_host(
    control_socket_path: Path,
) -> None:
    with FakeBarged(control_socket_path=control_socket_path) as fake:
        assert fake.socket_path is not None
        _keys, started = request_pairing(fake, "Steam Deck")
        transport = UnixSocketHttpTransport(fake.socket_path)

        response = transport.request(
            "GET",
            "192.0.2.1",
            9777,
            "/v1/pair/pending",
            {"Origin": "https://evil.example", "Host": "evil.example"},
            b"",
            2.0,
        )

        assert response.status == 200
        _method, _path, headers = fake.socket_requests[-1]
        assert headers.get("host") == "localhost"
        assert "origin" not in headers
        assert started["request_id"] in protocol.decode_pending_pairs(
            response.body
        ).requests[0].request_id


def test_control_socket_location_decoding_is_strict() -> None:
    location = protocol.decode_control_socket_location(
        json.dumps(
            {
                "schema": protocol.CONTROL_SOCKET_SCHEMA,
                "socket": "/run/user/1000/barged/control.sock",
            }
        ).encode()
    )
    assert location.socket == "/run/user/1000/barged/control.sock"

    for document in (
        {"schema": protocol.CONTROL_SOCKET_SCHEMA, "socket": "control.sock"},
        {"schema": protocol.CONTROL_SOCKET_SCHEMA, "socket": "/tmp/x.sock", "extra": 1},
        {"schema": "barge.control-socket/2", "socket": "/tmp/x.sock"},
    ):
        with pytest.raises(BargeError):
            protocol.decode_control_socket_location(json.dumps(document).encode())


def test_the_backend_must_not_ask_decky_to_run_it_as_root() -> None:
    """barged's control socket refuses root; a `root` flag would break local approval."""
    plugin_json = json.loads(
        (Path(__file__).resolve().parent.parent / "plugin.json").read_text(encoding="utf-8")
    )
    assert "root" not in plugin_json.get("flags", [])
