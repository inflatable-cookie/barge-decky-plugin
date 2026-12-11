"""Barge daemon protocol schemas, document types, and strict codecs.

Matches `crates/barge-machine/src/protocol.rs`. Pairing and client-management
codecs validate the schema and document fields. State, presence results and
run events accept additive fields. The state decoder also reads the
pre-discovery `barge.machine-state/1` schema for older daemons.
"""

from __future__ import annotations

import json
import unicodedata
from dataclasses import dataclass
from ipaddress import IPv6Address, ip_address
from typing import Any, Dict, List, Literal, Optional, Tuple

from . import auth, wol
from .errors import BargeError

STATE_SCHEMA = "barge.machine-state/2"
_LEGACY_STATE_SCHEMA = "barge.machine-state/1"
POWER_REQUEST_SCHEMA = "barge.power-request/1"
POWER_RESULT_SCHEMA = "barge.power-result/1"
CANCEL_SCHEMA = "barge.power-cancel/1"
CANCEL_RESULT_SCHEMA = "barge.power-cancel-result/1"
PAIR_REQUEST_SCHEMA = "barge.pair-request/1"
PAIR_RESPONSE_SCHEMA = "barge.pair-response/1"
PAIR_COMMIT_SCHEMA = "barge.pair-request/2"
PAIR_COMMIT_RESPONSE_SCHEMA = "barge.pair-response/2"
PAIR_REVEAL_SCHEMA = "barge.pair-reveal/2"
PAIR_STATUS_SCHEMA = "barge.pair-status/1"
PAIR_PENDING_SCHEMA = "barge.pair-pending/1"
PAIR_DECISION_SCHEMA = "barge.pair-decision/1"
PAIR_APPROVED_SCHEMA = "barge.pair-approved/1"
PAIR_DENIED_SCHEMA = "barge.pair-denied/1"
CLIENTS_SCHEMA = "barge.clients/1"
CLIENT_REVOKED_SCHEMA = "barge.client-revoked/1"
CONTROL_SOCKET_SCHEMA = "barge.control-socket/1"
PRESENCE_RESULT_SCHEMA = "barge.presence-result/1"
DAEMON_ERROR_SCHEMA = "barge.daemon-error/1"
RUN_STREAM_EVENT_SCHEMA = "barge.run-stream-event/1"
RUN_KEEPALIVE_HEADER = "x-barge-run-keepalive"

DEFAULT_DAEMON_PORT = 9777
DEFAULT_POWER_DELAY_S = 15
MAX_POWER_DELAY_S = 3600
MACHINE_ID_HEX_LEN = 32
MIN_PRESENCE_TTL_S = 30
MAX_PRESENCE_TTL_S = 900
MAX_PRESENCE_REASON_BYTES = 200

PowerActionKind = Literal["sleep", "restart", "shutdown"]
PowerState = Literal["awake", "asleep", "unknown"]
PairStatus = Literal["pending", "approved", "denied", "expired"]

_VALID_ACTIONS = frozenset(("sleep", "restart", "shutdown"))
_VALID_POWER_STATES = frozenset(("awake", "asleep", "unknown"))
_VALID_PAIR_STATUSES = frozenset(("pending", "approved", "denied", "expired"))
_SUPPORTED_STATE_SCHEMAS = frozenset((STATE_SCHEMA, _LEGACY_STATE_SCHEMA))
_PATH_SEGMENT_CHARS = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_"
)


def _is_non_negative_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _reject_unknown_fields(doc: Dict[str, Any], allowed: frozenset, label: str) -> None:
    extra = set(doc.keys()) - allowed
    if extra:
        names = ", ".join(sorted(extra))
        raise BargeError("unknown_state", f"malformed {label}: unexpected field(s): {names}")


def _require_schema(doc: Dict[str, Any], expected: str) -> None:
    actual = doc.get("schema", "")
    if not isinstance(actual, str):
        actual = ""
    if actual != expected:
        raise BargeError(
            "unknown_state",
            f"daemon answered with schema {actual!r}, not {expected}",
        )


def _require_schema_in(doc: Dict[str, Any], expected: frozenset, label: str) -> str:
    actual = doc.get("schema", "")
    if not isinstance(actual, str) or actual not in expected:
        raise BargeError(
            "unknown_state",
            f"daemon answered with schema {actual!r}; expected one of "
            f"{', '.join(sorted(expected))} ({label})",
        )
    return actual


def _parse_json_object(body: bytes, context: str) -> Dict[str, Any]:
    try:
        text = body.decode("utf-8")
        value = json.loads(text)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BargeError(
            "unknown_state",
            f"{context}: document is not valid JSON: {exc}",
        ) from exc
    if not isinstance(value, dict):
        raise BargeError("unknown_state", f"{context}: expected JSON object")
    return value


def _require_text(doc: Dict[str, Any], field: str, label: str, *, max_len: int = 256) -> str:
    value = doc.get(field)
    if not isinstance(value, str) or not value.strip() or len(value) > max_len:
        raise BargeError("unknown_state", f"malformed {label}: invalid {field}")
    return value


def _require_object(doc: Dict[str, Any], field: str, label: str) -> Dict[str, Any]:
    value = doc.get(field)
    if not isinstance(value, dict):
        raise BargeError("unknown_state", f"malformed {label}: invalid {field}")
    return value


def _require_list(doc: Dict[str, Any], field: str, label: str) -> List[Any]:
    value = doc.get(field)
    if not isinstance(value, list):
        raise BargeError("unknown_state", f"malformed {label}: invalid {field}")
    return value


def validate_path_segment(value: str, label: str) -> str:
    """Reject identifiers that cannot be one daemon path segment (matching `barged`)."""
    if not value or len(value) > 128 or any(ch not in _PATH_SEGMENT_CHARS for ch in value):
        raise BargeError(
            "usage",
            f"{label} must be a non-empty alphanumeric, '-' or '_' identifier",
        )
    return value


def is_machine_id(value: str) -> bool:
    """True for barged's stable machine ID: 32 lowercase hex characters."""
    return (
        isinstance(value, str)
        and len(value) == MACHINE_ID_HEX_LEN
        and all(ch in "0123456789abcdef" for ch in value)
    )


def _optional_machine_id(doc: Dict[str, Any], field: str, label: str) -> str:
    value = doc.get(field, "")
    if value is None:
        return ""
    if not isinstance(value, str):
        raise BargeError("unknown_state", f"malformed {label}: invalid {field}")
    if value and not is_machine_id(value):
        raise BargeError(
            "unknown_state",
            f"malformed {label}: {field} must be 32 lowercase hex characters",
        )
    return value


def _optional_mac(doc: Dict[str, Any], field: str, label: str) -> Optional[str]:
    value = doc.get(field)
    if value is None:
        return None
    if not isinstance(value, str):
        raise BargeError("unknown_state", f"malformed {label}: invalid {field}")
    try:
        return wol.format_mac(wol.parse_mac(value))
    except BargeError:
        raise BargeError("unknown_state", f"malformed {label}: invalid {field}") from None


def _optional_text(doc: Dict[str, Any], field: str, label: str) -> Optional[str]:
    """Read an additive optional string (such as a tailnet field) or None."""
    value = doc.get(field)
    if value is None:
        return None
    if not isinstance(value, str):
        raise BargeError("unknown_state", f"malformed {label}: invalid {field}")
    return value


def _optional_broadcast(doc: Dict[str, Any], field: str, label: str) -> Optional[str]:
    value = doc.get(field)
    if value is None:
        return None
    if not isinstance(value, str):
        raise BargeError("unknown_state", f"malformed {label}: invalid {field}")
    try:
        return wol.validate_broadcast(value)
    except BargeError:
        raise BargeError("unknown_state", f"malformed {label}: invalid {field}") from None


@dataclass(frozen=True)
class Pending:
    """A power action counting down on barged."""

    action: PowerActionKind
    deadline_unix_ms: int


@dataclass(frozen=True)
class DaemonState:
    """Machine state reported by GET /v1/state."""

    schema: str
    power: PowerState
    observed_at_unix_ms: int
    pending: Optional[Pending] = None
    machine_id: str = ""
    mac: Optional[str] = None
    broadcast: Optional[str] = None
    tailscale_name: Optional[str] = None
    tailscale_ip: Optional[str] = None
    sealing_public_key: Optional[str] = None
    lan_endpoint: Optional[Tuple[str, int]] = None
    authenticated: bool = False

    def confirms_lan_endpoint(self, address: str, port: int) -> bool:
        return self.lan_endpoint == (_canonical_ip(address), port)


@dataclass(frozen=True)
class DaemonPin:
    """Public daemon identity learned from a MAC-verified state response."""

    machine_id: str
    sealing_public_key: str
    pinned_tofu: bool

    def __post_init__(self) -> None:
        if not is_machine_id(self.machine_id):
            raise BargeError("refused", "authenticated daemon did not report a valid machine ID")
        if (
            not isinstance(self.sealing_public_key, str)
            or auth.decode_lowercase_hex(self.sealing_public_key, 32) is None
        ):
            raise BargeError("refused", "authenticated daemon did not report a valid sealing key")
        if not isinstance(self.pinned_tofu, bool):
            raise BargeError("unknown_state", "pinned_tofu must be a boolean")

    @classmethod
    def from_state(cls, state: DaemonState, *, pinned_tofu: bool) -> DaemonPin:
        if not state.authenticated:
            raise BargeError("refused", "daemon state is unsigned")
        return cls(state.machine_id, state.sealing_public_key or "", pinned_tofu)

    def check(self, state: DaemonState) -> None:
        if state.machine_id != self.machine_id:
            raise BargeError("refused", "daemon machine ID differs from its stored pin")
        if state.sealing_public_key != self.sealing_public_key:
            raise BargeError(
                "refused",
                "daemon sealing key differs from its stored pin. "
                "Verify the PC, then unpair and re-pair in Settings",
            )


@dataclass(frozen=True)
class PowerResult:
    """Acceptance response from POST /v1/power."""

    schema: str
    action: PowerActionKind
    deadline_unix_ms: int


@dataclass(frozen=True)
class CancelResult:
    """Answer from POST /v1/power/cancel."""

    schema: str
    cancelled: bool


@dataclass(frozen=True)
class PairResponse:
    """Answer to POST /v1/pair: the daemon's ephemeral public key and request ID."""

    schema: str
    request_id: str
    public_key: str
    expires_at_unix_ms: int


@dataclass(frozen=True)
class PairStatusResponse:
    """Answer to GET /v1/pair/<request_id>."""

    schema: str
    request_id: str
    status: PairStatus
    client_id: Optional[str] = None


@dataclass(frozen=True)
class PendingPairRequest:
    """One request waiting for an operator decision."""

    request_id: str
    client_name: str
    code: str
    created_at_unix_ms: int
    expires_at_unix_ms: int


@dataclass(frozen=True)
class PendingPairList:
    """Answer to GET /v1/pair/pending."""

    schema: str
    requests: List[PendingPairRequest]


@dataclass(frozen=True)
class PairedClient:
    """A paired client's public metadata (never includes the key)."""

    id: str
    name: str
    paired_at_unix_ms: int


@dataclass(frozen=True)
class PairApproved:
    """Answer to POST /v1/pair/<request_id>/approve."""

    schema: str
    request_id: str
    client: PairedClient


@dataclass(frozen=True)
class PairDenied:
    """Answer to POST /v1/pair/<request_id>/deny."""

    schema: str
    request_id: str


@dataclass(frozen=True)
class ClientList:
    """Answer to GET /v1/clients."""

    schema: str
    clients: List[PairedClient]


@dataclass(frozen=True)
class ClientRevoked:
    """Answer to DELETE /v1/clients/<client_id>."""

    schema: str
    client_id: str


@dataclass(frozen=True)
class ControlSocketLocation:
    """Answer to GET /v1/control-socket: where this daemon's control socket lives."""

    schema: str
    socket: str


@dataclass(frozen=True)
class PresenceResult:
    """Answer from POST /v1/presence/hold or /v1/presence/release."""

    schema: str
    until_unix_ms: Optional[int]


def validate_power_action(action: str) -> PowerActionKind:
    """Validate that a power action is in the closed set barged accepts."""
    if action not in _VALID_ACTIONS:
        raise BargeError(
            "usage",
            f"invalid power action {action!r}; expected sleep, restart, or shutdown",
        )
    return action  # type: ignore[return-value]


def validate_delay_s(delay_s: int) -> int:
    """Validate countdown delay seconds (0-3600)."""
    if isinstance(delay_s, bool) or not isinstance(delay_s, int) or not (0 <= delay_s <= MAX_POWER_DELAY_S):
        raise BargeError(
            "usage",
            f"delay must be 0-{MAX_POWER_DELAY_S} seconds, not {delay_s!r}",
        )
    return delay_s


def encode_power_request(action: PowerActionKind, delay_s: int) -> bytes:
    """Encode POST /v1/power JSON request bytes."""
    validate_power_action(action)
    validate_delay_s(delay_s)
    payload = {
        "schema": POWER_REQUEST_SCHEMA,
        "action": action,
        "delay_s": delay_s,
    }
    return json.dumps(payload, separators=(",", ":")).encode("utf-8")


def encode_cancel_request() -> bytes:
    """Encode POST /v1/power/cancel JSON request bytes."""
    payload = {"schema": CANCEL_SCHEMA}
    return json.dumps(payload, separators=(",", ":")).encode("utf-8")


def encode_presence_hold(ttl_s: int, reason: str) -> bytes:
    """Encode POST /v1/presence/hold bytes: exactly `{"ttl_s":N,"reason":"..."}`."""
    if (
        isinstance(ttl_s, bool)
        or not isinstance(ttl_s, int)
        or not (MIN_PRESENCE_TTL_S <= ttl_s <= MAX_PRESENCE_TTL_S)
    ):
        raise BargeError(
            "usage",
            f"presence hold must last {MIN_PRESENCE_TTL_S}-{MAX_PRESENCE_TTL_S} seconds, "
            f"not {ttl_s!r}",
        )
    # barged rejects Unicode control characters (`char::is_control`, category Cc).
    if len(reason.encode("utf-8")) > MAX_PRESENCE_REASON_BYTES or any(
        unicodedata.category(ch) == "Cc" for ch in reason
    ):
        raise BargeError(
            "usage",
            f"presence reason must be at most {MAX_PRESENCE_REASON_BYTES} bytes "
            "with no control characters",
        )
    payload = {"ttl_s": ttl_s, "reason": reason}
    return json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def encode_presence_release() -> bytes:
    """Encode POST /v1/presence/release bytes: an empty object."""
    return b"{}"


def _encode_pair_start(schema: str, client_name: str, field: str, value: str) -> bytes:
    name = client_name.strip()
    try:
        name_bytes = name.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise BargeError("usage", "client name must be valid UTF-8") from exc
    if not 1 <= len(name_bytes) <= 64 or any(unicodedata.category(ch) == "Cc" for ch in name):
        raise BargeError("usage", "client name must be 1-64 bytes of printable text")
    value = value.strip()
    if auth.decode_lowercase_hex(value, 32) is None:
        raise BargeError("usage", f"{field} must be 64 lowercase hexadecimal characters")
    payload = {"schema": schema, "client_name": name, field: value}
    return json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def encode_pair_request(client_name: str, public_key_hex: str) -> bytes:
    """Encode legacy POST /v1/pair."""
    return _encode_pair_start(PAIR_REQUEST_SCHEMA, client_name, "public_key", public_key_hex)


def encode_pair_commit(client_name: str, commitment: str) -> bytes:
    """Encode v2 POST /v1/pair, containing only the commitment."""
    return _encode_pair_start(PAIR_COMMIT_SCHEMA, client_name, "commitment", commitment)


def encode_pair_reveal(public_key_hex: str) -> bytes:
    """Encode POST /v1/pair/<id>/reveal."""
    if auth.decode_lowercase_hex(public_key_hex, 32) is None:
        raise BargeError("usage", "public_key must be 64 lowercase hexadecimal characters")
    payload = {"schema": PAIR_REVEAL_SCHEMA, "public_key": public_key_hex}
    return json.dumps(payload, separators=(",", ":")).encode("utf-8")


def is_legacy_pair_refusal(status: int, body: bytes) -> bool:
    """Recognize barged's v1-only schema refusal to a well-formed v2 commit."""
    if status != 400:
        return False
    try:
        doc = _parse_json_object(body, "pair response")
    except BargeError:
        return False
    message = doc.get("message")
    if (
        doc.get("schema") != DAEMON_ERROR_SCHEMA
        or doc.get("error") != "bad_request"
        or not isinstance(message, str)
    ):
        return False
    # Old barged deserializes the v1 document before checking its schema.
    return message.startswith(
        "the request body is not a valid document: unknown field `commitment`, "
        "expected one of `schema`, `client_name`, `public_key` at line "
    ) or message == f'expected schema {PAIR_REQUEST_SCHEMA}, not "{PAIR_COMMIT_SCHEMA}"'


def encode_pair_decision() -> bytes:
    """Encode the optional approve/deny body."""
    return json.dumps({"schema": PAIR_DECISION_SCHEMA}, separators=(",", ":")).encode("utf-8")


def _canonical_ip(address: str) -> str:
    ip = ip_address(address)
    if isinstance(ip, IPv6Address) and ip.ipv4_mapped is not None:
        return str(ip.ipv4_mapped)
    return str(ip)


def _optional_lan_endpoint(doc: Dict[str, Any], schema: str) -> Optional[Tuple[str, int]]:
    value = _optional_text(doc, "lan_endpoint", schema)
    if value is None:
        return None
    address, separator, port = value.rpartition(":")
    try:
        if not separator or not port.isascii() or not port.isdecimal():
            raise ValueError
        if address.startswith("[") and address.endswith("]") and ":" in address:
            address = address[1:-1]
        elif ":" in address:
            raise ValueError
        if not 0 <= int(port) <= 65535:
            raise ValueError
        return _canonical_ip(address), int(port)
    except ValueError as exc:
        raise BargeError("unknown_state", f"malformed {schema}: invalid lan_endpoint") from exc


def decode_state(body: bytes) -> DaemonState:
    """Decode state, including the optional endpoint and daemon sealing key."""
    doc = _parse_json_object(body, "state response")
    schema = _require_schema_in(doc, _SUPPORTED_STATE_SCHEMAS, "state response")
    # No unknown-field rejection here: see the module docstring.

    power = doc.get("power")
    if not isinstance(power, str) or power not in _VALID_POWER_STATES:
        raise BargeError("unknown_state", f"malformed {schema}: invalid power {power!r}")

    observed_at = doc.get("observed_at_unix_ms")
    if not _is_non_negative_int(observed_at):
        raise BargeError(
            "unknown_state",
            f"malformed {schema}: invalid observed_at_unix_ms",
        )

    pending_raw = doc.get("pending")
    pending: Optional[Pending] = None
    if pending_raw is not None:
        if not isinstance(pending_raw, dict):
            raise BargeError("unknown_state", f"malformed {schema}: invalid pending")
        _reject_unknown_fields(
            pending_raw,
            frozenset(("action", "deadline_unix_ms")),
            "pending",
        )
        action = pending_raw.get("action")
        deadline = pending_raw.get("deadline_unix_ms")
        if not isinstance(action, str) or action not in _VALID_ACTIONS:
            raise BargeError("unknown_state", f"malformed {schema}: invalid pending action")
        if not _is_non_negative_int(deadline):
            raise BargeError("unknown_state", f"malformed {schema}: invalid pending deadline")
        pending = Pending(action=action, deadline_unix_ms=deadline)  # type: ignore[arg-type]

    on_v2 = schema == STATE_SCHEMA
    return DaemonState(
        schema=schema,
        power=power,  # type: ignore[arg-type]
        observed_at_unix_ms=observed_at,
        pending=pending,
        machine_id=_optional_machine_id(doc, "machine_id", schema) if on_v2 else "",
        mac=_optional_mac(doc, "mac", schema) if on_v2 else None,
        broadcast=_optional_broadcast(doc, "broadcast", schema) if on_v2 else None,
        tailscale_name=_optional_text(doc, "tailscale_name", schema) if on_v2 else None,
        tailscale_ip=_optional_text(doc, "tailscale_ip", schema) if on_v2 else None,
        sealing_public_key=_optional_text(doc, "sealing_public_key", schema) if on_v2 else None,
        lan_endpoint=_optional_lan_endpoint(doc, schema) if on_v2 else None,
    )


def decode_run_stream_event(
    line: bytes, status: int, next_seq: int, mac: Optional[auth.ResponseMac],
) -> Dict[str, Any]:
    """Authenticate the original NDJSON bytes and check stream ordering."""
    message = "missing or invalid daemon response authentication on run stream"
    if mac is not None:
        if not line.endswith(b'"}\n'):
            raise BargeError("unknown_state", message)
        payload, separator, tag = line[:-3].rpartition(b',"response_mac":"')
        body = payload + b"}"
        if not separator or not tag.isascii() or not mac.verify(
            status, "run-event", body, tag.decode("ascii")
        ):
            raise BargeError("unknown_state", message)
    else:
        body = line
    doc = _parse_json_object(body, "run stream event")
    _require_schema(doc, RUN_STREAM_EVENT_SCHEMA)
    seq = doc.get("seq")
    if "response_mac" in doc or not _is_non_negative_int(seq) or seq != next_seq:
        raise BargeError("unknown_state", message)
    event = _require_object(doc, "event", RUN_STREAM_EVENT_SCHEMA)
    _require_text(event, "kind", RUN_STREAM_EVENT_SCHEMA)
    if not _is_non_negative_int(doc.get("timestamp_unix_ms")):
        raise BargeError("unknown_state", "run stream event has an invalid timestamp")
    return doc


def decode_power_result(body: bytes) -> PowerResult:
    """Decode and validate a barge.power-result/1 document."""
    doc = _parse_json_object(body, "power response")
    _require_schema(doc, POWER_RESULT_SCHEMA)
    _reject_unknown_fields(
        doc,
        frozenset(("schema", "action", "deadline_unix_ms")),
        POWER_RESULT_SCHEMA,
    )
    action = doc.get("action")
    deadline = doc.get("deadline_unix_ms")
    if not isinstance(action, str) or action not in _VALID_ACTIONS:
        raise BargeError("unknown_state", f"malformed {POWER_RESULT_SCHEMA}: invalid action")
    if not _is_non_negative_int(deadline):
        raise BargeError("unknown_state", f"malformed {POWER_RESULT_SCHEMA}: invalid deadline")
    return PowerResult(
        schema=POWER_RESULT_SCHEMA,
        action=action,  # type: ignore[arg-type]
        deadline_unix_ms=deadline,
    )


def decode_cancel_result(body: bytes) -> CancelResult:
    """Decode and validate a barge.power-cancel-result/1 document."""
    doc = _parse_json_object(body, "cancel response")
    _require_schema(doc, CANCEL_RESULT_SCHEMA)
    _reject_unknown_fields(
        doc,
        frozenset(("schema", "cancelled")),
        CANCEL_RESULT_SCHEMA,
    )
    cancelled = doc.get("cancelled")
    if not isinstance(cancelled, bool):
        raise BargeError("unknown_state", f"malformed {CANCEL_RESULT_SCHEMA}: invalid cancelled")
    return CancelResult(schema=CANCEL_RESULT_SCHEMA, cancelled=cancelled)


def decode_pair_response(body: bytes, schema: str = PAIR_RESPONSE_SCHEMA) -> PairResponse:
    """Decode the response for the requested pairing version."""
    doc = _parse_json_object(body, "pair response")
    _require_schema(doc, schema)
    _reject_unknown_fields(
        doc,
        frozenset(("schema", "request_id", "public_key", "expires_at_unix_ms")),
        schema,
    )
    request_id = validate_path_segment(
        _require_text(doc, "request_id", schema), "request_id"
    )
    public_key = doc.get("public_key")
    if not isinstance(public_key, str) or auth.decode_lowercase_hex(public_key, 32) is None:
        raise BargeError(
            "unknown_state",
            f"malformed {schema}: public_key must be 64 lowercase hex characters",
        )
    expires_at = doc.get("expires_at_unix_ms")
    if not _is_non_negative_int(expires_at):
        raise BargeError(
            "unknown_state",
            f"malformed {schema}: invalid expires_at_unix_ms",
        )
    return PairResponse(
        schema=schema,
        request_id=request_id,
        public_key=public_key,
        expires_at_unix_ms=expires_at,
    )


def decode_pair_status(body: bytes) -> PairStatusResponse:
    """Decode and validate a barge.pair-status/1 document."""
    doc = _parse_json_object(body, "pair status response")
    _require_schema(doc, PAIR_STATUS_SCHEMA)
    _reject_unknown_fields(
        doc,
        frozenset(("schema", "request_id", "status", "client_id")),
        PAIR_STATUS_SCHEMA,
    )
    request_id = validate_path_segment(
        _require_text(doc, "request_id", PAIR_STATUS_SCHEMA), "request_id"
    )
    status = doc.get("status")
    if not isinstance(status, str) or status not in _VALID_PAIR_STATUSES:
        raise BargeError(
            "unknown_state",
            f"malformed {PAIR_STATUS_SCHEMA}: invalid status {status!r}",
        )
    client_id_raw = doc.get("client_id")
    client_id: Optional[str] = None
    if client_id_raw is not None:
        if not isinstance(client_id_raw, str):
            raise BargeError("unknown_state", f"malformed {PAIR_STATUS_SCHEMA}: invalid client_id")
        client_id = validate_path_segment(client_id_raw, "client_id")
    if status == "approved" and client_id is None:
        raise BargeError(
            "unknown_state",
            f"malformed {PAIR_STATUS_SCHEMA}: approved without a client_id",
        )
    return PairStatusResponse(
        schema=PAIR_STATUS_SCHEMA,
        request_id=request_id,
        status=status,  # type: ignore[arg-type]
        client_id=client_id,
    )


def _decode_pending_request(entry: Any) -> PendingPairRequest:
    label = f"{PAIR_PENDING_SCHEMA} request"
    if not isinstance(entry, dict):
        raise BargeError("unknown_state", f"malformed {label}")
    _reject_unknown_fields(
        entry,
        frozenset(
            (
                "request_id",
                "client_name",
                "code",
                "created_at_unix_ms",
                "expires_at_unix_ms",
            )
        ),
        label,
    )
    request_id = validate_path_segment(_require_text(entry, "request_id", label), "request_id")
    client_name = _require_text(entry, "client_name", label, max_len=128)
    code = entry.get("code")
    if not isinstance(code, str) or len(code) != 6 or not code.isdigit():
        raise BargeError("unknown_state", f"malformed {label}: code must be six digits")
    created = entry.get("created_at_unix_ms")
    expires = entry.get("expires_at_unix_ms")
    if not _is_non_negative_int(created) or not _is_non_negative_int(expires):
        raise BargeError("unknown_state", f"malformed {label}: invalid timestamps")
    return PendingPairRequest(
        request_id=request_id,
        client_name=client_name,
        code=code,
        created_at_unix_ms=created,
        expires_at_unix_ms=expires,
    )


def decode_pending_pairs(body: bytes) -> PendingPairList:
    """Decode and validate a barge.pair-pending/1 document."""
    doc = _parse_json_object(body, "pending pair response")
    _require_schema(doc, PAIR_PENDING_SCHEMA)
    _reject_unknown_fields(doc, frozenset(("schema", "requests")), PAIR_PENDING_SCHEMA)
    requests = [
        _decode_pending_request(entry)
        for entry in _require_list(doc, "requests", PAIR_PENDING_SCHEMA)
    ]
    return PendingPairList(schema=PAIR_PENDING_SCHEMA, requests=requests)


def _decode_paired_client(entry: Any) -> PairedClient:
    label = "paired client"
    if not isinstance(entry, dict):
        raise BargeError("unknown_state", f"malformed {label}")
    _reject_unknown_fields(
        entry,
        frozenset(("id", "name", "paired_at_unix_ms")),
        label,
    )
    client_id = validate_path_segment(_require_text(entry, "id", label), "client id")
    paired_at = entry.get("paired_at_unix_ms")
    if not _is_non_negative_int(paired_at):
        raise BargeError("unknown_state", f"malformed {label}: invalid paired_at_unix_ms")
    return PairedClient(
        id=client_id,
        name=_require_text(entry, "name", label, max_len=128),
        paired_at_unix_ms=paired_at,
    )


def decode_pair_approved(body: bytes) -> PairApproved:
    """Decode and validate a barge.pair-approved/1 document."""
    doc = _parse_json_object(body, "pair approval response")
    _require_schema(doc, PAIR_APPROVED_SCHEMA)
    _reject_unknown_fields(
        doc,
        frozenset(("schema", "request_id", "client")),
        PAIR_APPROVED_SCHEMA,
    )
    return PairApproved(
        schema=PAIR_APPROVED_SCHEMA,
        request_id=validate_path_segment(
            _require_text(doc, "request_id", PAIR_APPROVED_SCHEMA), "request_id"
        ),
        client=_decode_paired_client(_require_object(doc, "client", PAIR_APPROVED_SCHEMA)),
    )


def decode_pair_denied(body: bytes) -> PairDenied:
    """Decode and validate a barge.pair-denied/1 document."""
    doc = _parse_json_object(body, "pair denial response")
    _require_schema(doc, PAIR_DENIED_SCHEMA)
    _reject_unknown_fields(doc, frozenset(("schema", "request_id")), PAIR_DENIED_SCHEMA)
    return PairDenied(
        schema=PAIR_DENIED_SCHEMA,
        request_id=validate_path_segment(
            _require_text(doc, "request_id", PAIR_DENIED_SCHEMA), "request_id"
        ),
    )


def decode_clients(body: bytes) -> ClientList:
    """Decode and validate a barge.clients/1 document."""
    doc = _parse_json_object(body, "clients response")
    _require_schema(doc, CLIENTS_SCHEMA)
    _reject_unknown_fields(doc, frozenset(("schema", "clients")), CLIENTS_SCHEMA)
    clients = [_decode_paired_client(entry) for entry in _require_list(doc, "clients", CLIENTS_SCHEMA)]
    return ClientList(schema=CLIENTS_SCHEMA, clients=clients)


def decode_client_revoked(body: bytes) -> ClientRevoked:
    """Decode and validate a barge.client-revoked/1 document."""
    doc = _parse_json_object(body, "client revocation response")
    _require_schema(doc, CLIENT_REVOKED_SCHEMA)
    _reject_unknown_fields(doc, frozenset(("schema", "client_id")), CLIENT_REVOKED_SCHEMA)
    return ClientRevoked(
        schema=CLIENT_REVOKED_SCHEMA,
        client_id=validate_path_segment(
            _require_text(doc, "client_id", CLIENT_REVOKED_SCHEMA), "client id"
        ),
    )


def decode_control_socket_location(body: bytes) -> ControlSocketLocation:
    """Decode and validate a barge.control-socket/1 document.

    barged only configures an absolute socket path (its default joins one onto
    its state directory), so a relative or control-character path is malformed
    here rather than something to resolve against this process's directory.
    """
    doc = _parse_json_object(body, "control socket response")
    _require_schema(doc, CONTROL_SOCKET_SCHEMA)
    _reject_unknown_fields(
        doc,
        frozenset(("schema", "socket")),
        CONTROL_SOCKET_SCHEMA,
    )
    socket = _require_text(doc, "socket", CONTROL_SOCKET_SCHEMA, max_len=512)
    if not socket.startswith("/") or any(
        unicodedata.category(ch) == "Cc" for ch in socket
    ):
        raise BargeError(
            "unknown_state",
            f"malformed {CONTROL_SOCKET_SCHEMA}: socket must be an absolute path",
        )
    return ControlSocketLocation(schema=CONTROL_SOCKET_SCHEMA, socket=socket)


def decode_presence_result(body: bytes) -> PresenceResult:
    """Decode a barge.presence-result/1 document; `until_unix_ms` is null after release."""
    doc = _parse_json_object(body, "presence response")
    _require_schema(doc, PRESENCE_RESULT_SCHEMA)
    # No unknown-field rejection: see the module docstring.
    if "until_unix_ms" not in doc:
        raise BargeError(
            "unknown_state", f"malformed {PRESENCE_RESULT_SCHEMA}: missing until_unix_ms"
        )
    until = doc["until_unix_ms"]
    if until is not None and not _is_non_negative_int(until):
        raise BargeError(
            "unknown_state", f"malformed {PRESENCE_RESULT_SCHEMA}: invalid until_unix_ms"
        )
    return PresenceResult(schema=PRESENCE_RESULT_SCHEMA, until_unix_ms=until)


def decode_error_message(body: bytes) -> str:
    """Extract the human message from a barge.daemon-error/1 body or fallback text."""
    try:
        doc = json.loads(body.decode("utf-8"))
        if isinstance(doc, dict) and doc.get("schema") == DAEMON_ERROR_SCHEMA:
            msg = doc.get("message")
            if isinstance(msg, str) and msg.strip():
                return msg.strip()
    except (UnicodeDecodeError, json.JSONDecodeError):
        pass
    text = body.decode("utf-8", errors="replace").strip()
    return text if text else "no detail"
