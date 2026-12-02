"""Keep a presence hold on the selected machine while the Deck is streaming from it.

While Steam Remote Play or Moonlight runs on the Deck, or the panel's gaming
toggle is on, the backend keeps a short presence hold on the selected paired
machine (`POST /v1/presence/hold` in Barge's machines protocol), so Barge
doesn't place builds there. The hold is refreshed every minute with a
three-minute TTL, so it lapses on its own if the Deck sleeps or the plugin
dies. When neither reason remains, the hold is released once.

Detection reads process names from /proc. It can't tell which PC a stream
comes from, so any stream counts as one from the selected machine.
"""

from __future__ import annotations

import asyncio
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Awaitable, Callable, Dict, Optional, Sequence, Tuple

from .errors import BargeError
from .link import MachineLink
from .state import now_ms

# Process names that mean "a stream is running". Steam Remote Play runs
# `streaming_client` only while a stream is active; Moonlight (often the
# com.moonlight_stream.Moonlight flatpak) runs as `moonlight` while it is open.
STREAMING_PROCESS_NAMES: Tuple[str, ...] = ("streaming_client", "moonlight")
HOLD_TTL_S = 180
REFRESH_INTERVAL_S = 60.0
UNLOAD_RELEASE_TIMEOUT_S = 2.0
STREAMING_REASON = "streaming"
GAMING_REASON = "gaming"
_COMM_LEN = 15  # the kernel truncates /proc/<pid>/comm to 15 characters


def detect_streaming(
    proc_root: Path = Path("/proc"),
    names: Sequence[str] = STREAMING_PROCESS_NAMES,
) -> Optional[str]:
    """Return the name of a running streaming process, or None.

    A process matches when its argv[0] basename equals a name, or its `comm`
    equals the name cut to the kernel's 15 characters (`streaming_clien`).
    Processes that exit mid-scan or can't be read are skipped.
    """
    try:
        entries = os.listdir(proc_root)
    except OSError:
        return None
    for entry in entries:
        if entry.isdigit():
            found = _match_process(proc_root / entry, names)
            if found is not None:
                return found
    return None


def _match_process(pid_dir: Path, names: Sequence[str]) -> Optional[str]:
    comm = _read_text(pid_dir / "comm").strip()
    argv0 = _read_text(pid_dir / "cmdline").split("\0", 1)[0]
    exe = argv0.rsplit("/", 1)[-1]
    for name in names:
        if exe == name or (comm and comm == name[:_COMM_LEN]):
            return name
    return None


def _read_text(path: Path) -> str:
    try:
        return path.read_bytes().decode("utf-8", errors="replace")
    except OSError:
        return ""


@dataclass(frozen=True)
class HoldTarget:
    """A paired machine the keeper can reach."""

    machine_id: str
    name: str
    link: MachineLink


@dataclass(frozen=True)
class _Hold:
    machine_id: str
    name: str
    reason: str
    until_unix_ms: int  # barged's expiry (the PC's clock), for display only
    local_until_ms: int  # the same expiry on the Deck's clock, for "has it lapsed?" checks


# Resolves a machine ID ("" for the selected machine) to a paired target, or None.
TargetFn = Callable[[str], Optional[HoldTarget]]
ErrorFn = Callable[[str, str, BargeError], None]


class PresenceKeeper:
    """Holds the selected machine while streaming or gaming, and releases it afterwards."""

    def __init__(
        self,
        target_fn: TargetFn,
        *,
        on_error: ErrorFn,
        on_change: Optional[Callable[[], Awaitable[None]]] = None,
        log_info: Callable[[str], None] = lambda _message: None,
        detect: Callable[[], Optional[str]] = detect_streaming,
        clock_ms: Callable[[], int] = now_ms,
        interval_s: float = REFRESH_INTERVAL_S,
    ) -> None:
        self._target_fn = target_fn
        self._on_error = on_error
        self._on_change = on_change
        self._log_info = log_info
        self._detect = detect
        self._clock_ms = clock_ms
        self._interval_s = interval_s
        self._gaming = False
        self._streaming: Optional[str] = None
        self._held: Optional[_Hold] = None
        # The last logged failure as (machine_id, message), so a failure that
        # repeats every tick is logged once.
        self._last_error: Optional[Tuple[str, str]] = None
        self._last_sync_ms: Optional[int] = None
        self._lock = asyncio.Lock()
        self._task: Optional[asyncio.Task[None]] = None

    def view(self) -> Dict[str, Any]:
        """What the panel shows: the toggle, detection, and the live hold if any."""
        held = self._held
        if held is not None and held.local_until_ms <= self._clock_ms():
            held = None
        return {
            "gaming": self._gaming,
            "streaming": self._streaming is not None,
            "machine_id": held.machine_id if held is not None else "",
            "reason": held.reason if held is not None else "",
            "until_unix_ms": held.until_unix_ms if held is not None else None,
            "error": self._last_error[1] if self._last_error is not None else None,
        }

    def start(self, loop: asyncio.AbstractEventLoop) -> None:
        """Start the refresh loop; the first check runs at once."""
        if self._task is None or self._task.done():
            self._task = loop.create_task(self._run())

    async def stop(self, release_timeout_s: float = UNLOAD_RELEASE_TIMEOUT_S) -> None:
        """Stop the loop and release a live hold if barged answers quickly.

        A hold request still in flight when the loop is cancelled can land after
        this returns; barged then keeps it until its TTL (at most HOLD_TTL_S).
        """
        if self._task is not None:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
            self._task = None
        self._gaming = False
        if self._held is None:
            return

        async def release() -> None:
            async with self._lock:  # wait out a toggle that is mid-request
                await self._release()

        try:
            await asyncio.wait_for(release(), timeout=release_timeout_s)
        except asyncio.TimeoutError:
            self._log_info("Left the presence hold to lapse: barged did not answer in time")

    async def release_machine(self, machine_id: str, timeout_s: float = UNLOAD_RELEASE_TIMEOUT_S) -> None:
        """Release a live hold on this machine now, before its key is removed. Best effort."""
        if self._held is None or self._held.machine_id != machine_id:
            return

        async def release() -> None:
            async with self._lock:
                if self._held is not None and self._held.machine_id == machine_id:
                    await self._release()
                    self._held = None  # the key is about to go, so a retry could not be signed

        try:
            await asyncio.wait_for(release(), timeout=timeout_s)
        except asyncio.TimeoutError:
            self._held = None
            self._log_info("Left the presence hold to lapse: barged did not answer in time")

    async def tick(self) -> None:
        """Check for a stream, then hold or release to match."""
        async with self._lock:
            await self._sync(gaming=None)

    async def set_gaming(self, on: bool) -> None:
        """Turn the gaming toggle on or off and apply it at once."""
        async with self._lock:
            await self._sync(gaming=on)

    async def _sync(self, *, gaming: Optional[bool]) -> None:
        before = self.view()
        now = self._clock_ms()
        if self._gaming and self._slept_since_last_sync(now):
            self._gaming = False
            self._log_info("Turned off Gaming: the Deck slept and the hold lapsed")
        if gaming is not None:
            self._gaming = gaming
        self._streaming = await asyncio.to_thread(self._detect)
        if self._streaming is not None:
            await self._hold(STREAMING_REASON)
        elif self._gaming:
            await self._hold(GAMING_REASON)
        else:
            await self._release()
        self._last_sync_ms = self._clock_ms()
        if self._on_change is not None and self.view() != before:
            await self._on_change()

    def _slept_since_last_sync(self, now: int) -> bool:
        """True when no refresh ran for a whole TTL, which the minute loop only misses asleep."""
        return self._last_sync_ms is not None and now - self._last_sync_ms > HOLD_TTL_S * 1000

    async def _hold(self, reason: str) -> None:
        target = self._target_fn("")
        if target is None:
            await self._release()
            return
        if self._held is not None and self._held.machine_id != target.machine_id:
            await self._release()
        try:
            reached = await asyncio.to_thread(
                target.link.run, lambda client: client.presence_hold(HOLD_TTL_S, reason)
            )
            until = reached.value.until_unix_ms
            if until is None:
                raise BargeError("unknown_state", "barged accepted the hold without an expiry")
        except BargeError as exc:
            self._fail(target.machine_id, target.name, exc)
            return
        previous = self._held
        local_until = self._clock_ms() + HOLD_TTL_S * 1000
        self._held = _Hold(target.machine_id, target.name, reason, until, local_until)
        self._last_error = None
        if previous is None or (previous.machine_id, previous.reason) != (target.machine_id, reason):
            self._log_info(f"Holding {target.name} ({reason})")

    async def _release(self) -> None:
        held = self._held
        if held is None:
            return
        target = self._target_fn(held.machine_id)
        if target is None or held.local_until_ms <= self._clock_ms():
            # The machine was removed or unpaired, or the hold already lapsed.
            self._held = None
            self._last_error = None  # so the next failure is logged afresh
            return
        try:
            await asyncio.to_thread(target.link.run, lambda client: client.presence_release())
        except BargeError as exc:
            self._fail(target.machine_id, target.name, exc)  # retried next tick while the hold is live
            return
        self._held = None
        self._last_error = None
        self._log_info(f"Released the hold on {target.name}")

    def _fail(self, machine_id: str, name: str, exc: BargeError) -> None:
        key = (machine_id, exc.message)
        if self._last_error == key:
            return
        self._last_error = key
        self._on_error(machine_id, name, exc)

    async def _run(self) -> None:
        while True:
            try:
                await self.tick()
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # a bug in one tick must not end the loop
                self._fail("", "", BargeError("io", f"presence hold check failed: {exc}"))
            await asyncio.sleep(self._interval_s)
