"""Client-side pairing: the X25519 exchange, the approval poll, and saving the machine.

`PairFlow` commits to its ephemeral key, derives the six-digit code after
receiving the daemon key, then reveals. After approval it verifies signed state
before saving the client key and public daemon identity.

The derived key and the ephemeral secret live only in this object and are never
rendered by `repr` or returned to the frontend.
"""

from __future__ import annotations

import asyncio
import socket
from dataclasses import dataclass
from typing import Any, Callable, Dict, Literal, Optional

from . import discovery, mdns, pairing, protocol, wol
from .config import ConfigStore, MachineConfig, machine_id_from_name, safe_optional_host
from .errors import BargeError
from .transport import DaemonClient, HttpTransport

PairingPhase = Literal["waiting", "approved", "denied", "expired", "failed"]

PairedCallback = Callable[[MachineConfig, str], None]


def default_client_name() -> str:
    """Name this plugin shows on the machine it pairs with ("Steam Deck wants to pair")."""
    try:
        hostname = socket.gethostname().strip()
    except OSError:
        hostname = ""
    lowered = hostname.lower()
    if not hostname or lowered in ("localhost", "localhost.localdomain"):
        return "Steam Deck"
    if lowered.startswith("steamdeck") or lowered == "deck":
        return "Steam Deck"
    return hostname


@dataclass
class PairingSession:
    """One in-flight pairing request. The derived key never leaves this object unwrapped."""

    discovered: mdns.DiscoveredMachine
    derived: pairing.DerivedPairing
    request_id: str
    expires_at_unix_ms: int
    v2: bool
    status: PairingPhase = "waiting"
    error: str = ""
    machine_id: str = ""
    client_id: str = ""

    def to_dict(self) -> Dict[str, Any]:
        """Frontend view: the code is shown, the key and secret are not."""
        return {
            "status": self.status,
            "code": self.derived.code,
            "name": self.discovered.name,
            "address": self.discovered.address,
            "port": self.discovered.port,
            "daemon_machine_id": self.discovered.id,
            "request_id": self.request_id,
            "expires_at_unix_ms": self.expires_at_unix_ms,
            "machine_id": self.machine_id,
            "error": self.error,
        }


@dataclass(frozen=True)
class PairingUpdate:
    """The result of one approval poll."""

    status: PairingPhase
    error: str = ""


class PairFlow:
    """Runs one pairing request at a time against a discovered machine."""

    def __init__(
        self,
        store: ConfigStore,
        transport: Optional[HttpTransport],
        *,
        on_paired: PairedCallback,
    ) -> None:
        self._store = store
        self._transport = transport
        self._on_paired = on_paired
        self._session: Optional[PairingSession] = None
        self._lock = asyncio.Lock()
        self._generation = 0

    @property
    def session(self) -> Optional[PairingSession]:
        return self._session

    def view(self) -> Optional[Dict[str, Any]]:
        return self._session.to_dict() if self._session is not None else None

    def is_waiting(self) -> bool:
        return self._session is not None and self._session.status == "waiting"

    def cancel(self) -> None:
        """Forget the request; barged lets it expire after two minutes."""
        self._session = None
        self._generation += 1

    async def start(
        self,
        found: mdns.DiscoveredMachine,
        client_name: str = "",
    ) -> Dict[str, Any]:
        """Open a pairing request and return its frontend view, including the code."""
        async with self._lock:
            if self.is_waiting():
                raise BargeError("usage", "a pairing request is already waiting")
            existing = discovery.match_machine(self._store.load(), found)
            if existing is not None and self._store.is_paired(existing.id):
                raise BargeError("usage", f"{existing.name} is already paired")
            generation = self._generation
            name = client_name.strip() or default_client_name()
            require_v2 = existing is not None and existing.daemon_pin is not None
            session = await asyncio.to_thread(self._begin, found, name, require_v2)
            if generation != self._generation:
                raise BargeError("refused", "pairing was cancelled")
            self._session = session
            return session.to_dict()

    def _begin(
        self, found: mdns.DiscoveredMachine, name: str, require_v2: bool,
    ) -> PairingSession:
        keys = pairing.PairingKeyPair.generate()
        client = DaemonClient.for_lan_unauthenticated(
            found.address, found.port, transport=self._transport
        )
        started = client.commit_pair(name, pairing.pairing_commitment(keys.public_key))
        v2 = started is not None
        if started is not None:
            derived = keys.derive_v2(pairing.parse_public_key(started.public_key), "client")
            client.reveal_pair(started.request_id, keys.public_key_hex())
        else:
            if require_v2:
                raise BargeError("refused", "this machine requires commit-reveal pairing")
            keys = pairing.PairingKeyPair.generate()
            started = client.start_pair(name, keys.public_key_hex())
            derived = keys.derive(pairing.parse_public_key(started.public_key), "client")
        return PairingSession(
            discovered=found,
            derived=derived,
            request_id=started.request_id,
            expires_at_unix_ms=started.expires_at_unix_ms,
            v2=v2,
        )

    async def poll(self) -> PairingUpdate:
        """Check the request; an approval saves the machine before returning."""
        async with self._lock:
            return await self._poll()

    async def _poll(self) -> PairingUpdate:
        session = self._session
        if session is None:
            return PairingUpdate("failed", "no pairing request is open")
        if session.status != "waiting":
            return PairingUpdate(session.status, session.error)

        client = DaemonClient.for_lan_unauthenticated(
            session.discovered.address,
            session.discovered.port,
            transport=self._transport,
        )
        try:
            status = await asyncio.to_thread(client.pair_status, session.request_id)
        except BargeError as exc:
            # A single failed poll keeps the request open; barged still has it.
            session.error = exc.message
            return PairingUpdate("waiting", exc.message)

        if self._session is not session:
            return PairingUpdate("failed", "pairing was cancelled")
        session.error = ""
        if status.status == "approved" and status.client_id is not None:
            await self._complete(session, status.client_id)
        elif status.status in ("denied", "expired"):
            session.status = status.status
        return PairingUpdate(session.status, session.error)

    async def _complete(self, session: PairingSession, client_id: str) -> None:
        """Save the approved machine: key first, then the list; learn details from state."""
        key = session.derived.key
        try:
            state = await self._state_after_approval(session, client_id, key)
        except BargeError as exc:
            # Retry transient state reads while approval is still available.
            session.error = exc.message
            if exc.kind not in ("unreachable", "io"):
                session.status = "failed"
            return
        if self._session is not session:
            return
        try:
            if state is not None and state.machine_id and state.machine_id != session.discovered.id:
                raise BargeError("refused", "barged reported a different machine ID")
            pin = (
                protocol.DaemonPin.from_state(state, pinned_tofu=not session.v2)
                if state is not None and state.authenticated else None
            )
            doc = self._store.load()
            existing = discovery.match_machine(doc, session.discovered)
            if existing is not None:
                if self._store.is_paired(existing.id):
                    raise BargeError("usage", f"{existing.name} is already paired")
                if existing.daemon_pin is not None and not session.v2:
                    raise BargeError("refused", "this machine requires commit-reveal pairing")
        except BargeError as exc:
            session.status = "failed"
            session.error = exc.message
            return
        local_id = (
            existing.id
            if existing is not None
            else machine_id_from_name(session.discovered.name, taken=doc.ids())
        )
        display_name = (
            existing.name
            if existing is not None
            else discovery.unique_display_name(doc, session.discovered.name)
        )
        try:
            tailscale_name = safe_optional_host(
                state.tailscale_name if state is not None else None,
                "tailscale name",
                existing.tailscale_name if existing is not None else "",
            )
            tailscale_ip = safe_optional_host(
                state.tailscale_ip if state is not None else None,
                "tailscale ip",
                existing.tailscale_ip if existing is not None else "",
            )
            last_path = (
                "lan"
                if state is not None
                else (existing.last_path if existing is not None else None)
            )
            config = MachineConfig.validated(
                machine_id=local_id,
                name=display_name,
                host=session.discovered.address,
                daemon_port=session.discovered.port,
                mac=state.mac if state is not None and state.mac else "",
                broadcast=(
                    state.broadcast
                    if state is not None and state.broadcast
                    else (existing.broadcast if existing is not None else wol.DEFAULT_BROADCAST)
                ),
                wol_port=existing.wol_port if existing is not None else wol.DEFAULT_WOL_PORT,
                delay_s=existing.delay_s if existing is not None else protocol.DEFAULT_POWER_DELAY_S,
                daemon_machine_id=(
                    state.machine_id
                    if state is not None and state.machine_id
                    else session.discovered.id
                ),
                client_id=client_id,
                tailscale_name=tailscale_name,
                tailscale_ip=tailscale_ip,
                last_path=last_path,
                daemon_pin=pin,
            )
            self._store.save_key(local_id, key.hex())
            try:
                self._store.save(doc.upsert(config, select=True))
            except BargeError:
                self._store.unpair(local_id)
                raise
        except BargeError as exc:
            # A failed local save can leave an approved client on the daemon.
            session.status = "failed"
            session.error = exc.message
            return

        session.status = "approved"
        session.machine_id = local_id
        session.client_id = client_id
        self._on_paired(config, client_id)

    async def _state_after_approval(
        self,
        session: PairingSession,
        client_id: str,
        key: bytes,
    ) -> Optional[protocol.DaemonState]:
        """Fetch the daemon's state with the new credentials to learn MAC and IDs."""
        client = DaemonClient.for_lan(
            session.discovered.address,
            session.discovered.port,
            key,
            client_id=client_id,
            transport=self._transport,
            require_response_mac=session.v2,
        )
        try:
            return await asyncio.to_thread(client.state)
        except BargeError as exc:
            if not session.v2 and exc.kind in ("unreachable", "io"):
                # Old daemons let a later poll fill in missing details.
                return None
            raise
