"""Authenticate barged's exact HTTP response and stream bytes before use."""

from __future__ import annotations

import json
from dataclasses import replace
from threading import Event
from typing import Any, Callable, Optional

import pytest

from barge_plugin import auth, protocol
from barge_plugin.errors import BargeError
from barge_plugin.transport import DaemonClient, HttpResponse, StdlibHttpTransport
from fake_daemon import FakeBarged


class ChangeResponse(StdlibHttpTransport):
    change: Optional[Callable[[HttpResponse], HttpResponse]] = None
    observed: Optional[HttpResponse] = None

    def request(self, *args: Any, **kwargs: Any) -> HttpResponse:
        response = super().request(*args, **kwargs)
        self.observed = response
        return response if self.change is None else self.change(response)


@pytest.mark.parametrize("fault", ["body", "status", "tag", "missing", "keepalive", "replay"])
def test_state_rejects_tampered_replayed_and_unsigned_responses(fault: str) -> None:
    key = b"\x07" * 32
    with FakeBarged(modern=True) as fake:
        fake.client_keys["legacy"] = key
        transport = ChangeResponse()
        client = DaemonClient.for_lan("127.0.0.1", fake.port, key, transport=transport)
        assert client.state().authenticated
        initial = transport.observed
        assert initial is not None
        assert initial.signature is not None

        def change(response: HttpResponse) -> HttpResponse:
            if fault == "body":
                return replace(response, body=response.body.replace(b'"awake"', b'"asleep"'))
            if fault == "status":
                return replace(response, status=202)
            if fault == "tag":
                return replace(response, signature="f" * 64)
            if fault == "missing":
                return replace(response, signature=None)
            if fault == "keepalive":
                return replace(response, keepalive=False)
            return initial

        transport.change = change
        with pytest.raises(BargeError, match="invalid daemon response authentication"):
            client.state()
        assert fake.requests[-1][2][auth.NONCE_HEADER] != fake.requests[-2][2][auth.NONCE_HEADER]


def test_signed_non_state_calls_share_downgrade_protection() -> None:
    key = b"\x07" * 32
    with FakeBarged(modern=True) as fake:
        fake.client_keys["legacy"] = key
        signing = Event()
        client = DaemonClient.for_lan("127.0.0.1", fake.port, key, response_signing=signing)
        assert client.presence_hold(30, "streaming").until_unix_ms is not None
        assert signing.is_set()
        fake.state_status = 500
        with pytest.raises(BargeError, match="HTTP 500.*state failed"):
            client.state()

        fake.sign_responses = False
        later_client = DaemonClient.for_lan("127.0.0.1", fake.port, key, response_signing=signing)
        with pytest.raises(BargeError, match="invalid daemon response authentication"):
            later_client.clients()
        with pytest.raises(BargeError, match="invalid daemon response authentication"):
            later_client.state()


def _event(seq: int, kind: str = "stage") -> dict[str, Any]:
    return {
        "schema": "barge.run-stream-event/1",
        "seq": seq,
        "timestamp_unix_ms": 42,
        "event": {"kind": kind, "stage": "running"} if kind == "stage" else {"kind": kind},
    }


@pytest.mark.parametrize("sequence", [[1, 2], [1, 1], [1, 3]])
def test_run_stream_checks_signed_header_and_sequence_before_delivering_events(
    sequence: list[int],
) -> None:
    key = b"\x07" * 32
    with FakeBarged(modern=True) as fake:
        fake.client_keys["legacy"] = key
        fake.run_events = [_event(sequence[0]), _event(sequence[1], "finished")]
        client = DaemonClient.for_lan("127.0.0.1", fake.port, key, require_response_mac=True)
        received: list[int] = []

        def record(event: dict[str, Any]) -> bool:
            received.append(event["seq"])
            return False

        if sequence == [1, 2]:
            client.run_stream("run-1", record)
            assert received == [1, 2]
        else:
            with pytest.raises(BargeError, match="invalid daemon response authentication"):
                client.run_stream("run-1", record)
            assert received == [1]

        fake.sign_responses = False
        received.clear()
        with pytest.raises(BargeError, match="invalid daemon response authentication"):
            client.run_stream("run-1", record)
        assert received == []


def test_stream_event_mac_binds_raw_bytes_to_the_stream_request() -> None:
    key = b"\x07" * 32
    mac = auth.ResponseMac(key, "ab" * 32)
    event = _event(1)
    body = json.dumps(event).encode("utf-8")
    tag = mac.sign(200, "run-event", body).encode("ascii")
    frame = body[:-1] + b',"response_mac":"' + tag + b'"}\n'
    assert protocol.decode_run_stream_event(frame, 200, 1, mac) == event

    with pytest.raises(BargeError, match="invalid daemon response authentication"):
        protocol.decode_run_stream_event(frame.replace(b'"running"', b'"syncing"'), 200, 1, mac)
    with pytest.raises(BargeError, match="invalid daemon response authentication"):
        protocol.decode_run_stream_event(frame, 200, 1, auth.ResponseMac(key, "cd" * 32))
    with pytest.raises(BargeError, match="invalid daemon response authentication"):
        protocol.decode_run_stream_event(body + b"\n", 200, 1, mac)
