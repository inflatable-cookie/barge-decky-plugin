"""Presence hold: request bytes and signing, stream detection, and the keeper's transitions."""

from __future__ import annotations

import asyncio
import socket
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

import pytest

from barge_plugin import auth, presence, protocol
from barge_plugin.config import ConfigStore, MachineConfig, MachinesDocument
from barge_plugin.errors import BargeError
from barge_plugin.link import MachineLink
from barge_plugin.presence import HoldTarget, PresenceKeeper, detect_streaming
from barge_plugin.service import BargeService
from barge_plugin.state import now_ms
from barge_plugin.transport import DaemonClient

from fake_daemon import FakeBarged
from support import NullTransport

KEY_HEX = "5e" * 32
KEY = bytes.fromhex(KEY_HEX)
CLIENT_ID = "deck-1"
HOLD = "/v1/presence/hold"
RELEASE = "/v1/presence/release"


def paired(daemon: FakeBarged) -> FakeBarged:
    daemon.clients[CLIENT_ID] = {"id": CLIENT_ID, "name": "Deck", "paired_at_unix_ms": 1}
    daemon.client_keys[CLIENT_ID] = KEY
    return daemon


def client_for(port: int, timeout_s: float = 5.0) -> DaemonClient:
    return DaemonClient.for_lan("127.0.0.1", port, KEY, client_id=CLIENT_ID, timeout_s=timeout_s)


def target_for(machine_id: str, port: int, timeout_s: float = 5.0) -> HoldTarget:
    return HoldTarget(machine_id, machine_id.upper(), MachineLink([("lan", client_for(port, timeout_s))]))


def paths(daemon: FakeBarged) -> List[str]:
    return [path for path, _body, _headers in daemon.presence_requests]


class Detector:
    """Stands in for /proc: the test says which streaming process is running."""

    def __init__(self) -> None:
        self.running: Optional[str] = None

    def __call__(self) -> Optional[str]:
        return self.running


class Recorder:
    def __init__(self) -> None:
        self.errors: List[Tuple[str, str, str]] = []
        self.info: List[str] = []

    def error(self, machine_id: str, _name: str, exc: BargeError) -> None:
        self.errors.append((machine_id, exc.kind, exc.message))


def make_keeper(
    targets: Dict[str, HoldTarget],
    detect: Callable[[], Optional[str]],
    recorder: Recorder,
    *,
    selected: Optional[List[str]] = None,
    clock_ms: Callable[[], int] = now_ms,
    on_change: Any = None,
    interval_s: float = presence.REFRESH_INTERVAL_S,
) -> PresenceKeeper:
    """Build a keeper whose selected machine is `selected[0]` (default: the only target)."""
    choice = selected if selected is not None else [next(iter(targets))]

    def target_fn(machine_id: str) -> Optional[HoldTarget]:
        return targets.get(machine_id or choice[0])

    return PresenceKeeper(
        target_fn,
        on_error=recorder.error,
        on_change=on_change,
        log_info=recorder.info.append,
        detect=detect,
        clock_ms=clock_ms,
        interval_s=interval_s,
    )


# --- Request bytes, signing and codecs -------------------------------------------------


def test_hold_and_release_send_the_documented_bytes_signed_with_the_client_key() -> None:
    with paired(FakeBarged()) as daemon:
        client = client_for(daemon.port)
        before = now_ms()
        held = client.presence_hold(180, "streaming")
        released = client.presence_release()

    assert held.until_unix_ms is not None and held.until_unix_ms >= before + 180_000
    assert released.until_unix_ms is None
    (hold_path, hold_body, hold_headers), (release_path, release_body, release_headers) = (
        daemon.presence_requests
    )
    assert (hold_path, hold_body) == (HOLD, b'{"ttl_s":180,"reason":"streaming"}')
    assert (release_path, release_body) == (RELEASE, b"{}")
    for path, body, headers in daemon.presence_requests:
        assert headers["content-type"] == "application/json"
        assert headers[auth.CLIENT_ID_HEADER] == CLIENT_ID
        assert auth.verify_request(
            KEY,
            "POST",
            path,
            headers[auth.TIMESTAMP_HEADER],
            headers[auth.NONCE_HEADER],
            body,
            headers[auth.SIGNATURE_HEADER],
        )
    assert hold_headers[auth.NONCE_HEADER] != release_headers[auth.NONCE_HEADER]


def test_a_refused_hold_is_a_refused_error_with_the_daemon_message() -> None:
    with FakeBarged() as daemon:  # no client key registered: barged answers 401
        with pytest.raises(BargeError) as refused:
            client_for(daemon.port).presence_hold(180, "streaming")
    assert refused.value.kind == "refused"
    assert "HTTP 401" in refused.value.message and "unknown client" in refused.value.message


@pytest.mark.parametrize("ttl_s", [29, 901, True, 180.0])
def test_hold_ttl_outside_30_to_900_whole_seconds_is_a_usage_error(ttl_s: Any) -> None:
    with pytest.raises(BargeError) as bad:
        protocol.encode_presence_hold(ttl_s, "streaming")
    assert bad.value.kind == "usage"


@pytest.mark.parametrize("reason", ["a" * 201, "é" * 101, "two\nlines", "bell\x07", "del\x7f"])
def test_hold_reason_over_200_bytes_or_with_control_characters_is_a_usage_error(reason: str) -> None:
    with pytest.raises(BargeError) as bad:
        protocol.encode_presence_hold(180, reason)
    assert bad.value.kind == "usage"


def test_hold_reason_may_be_empty_or_200_bytes_of_raw_utf8() -> None:
    assert protocol.encode_presence_hold(30, "") == b'{"ttl_s":30,"reason":""}'
    encoded = protocol.encode_presence_hold(900, "é" * 100)
    assert encoded == b'{"ttl_s":900,"reason":"' + ("é" * 100).encode("utf-8") + b'"}'


def test_presence_result_ignores_additive_fields_but_not_a_wrong_shape() -> None:
    ok = protocol.decode_presence_result(
        b'{"schema":"barge.presence-result/1","until_unix_ms":5,"extra":true}'
    )
    assert ok.until_unix_ms == 5
    for body in (
        b'{"schema":"barge.presence-result/2","until_unix_ms":5}',
        b'{"schema":"barge.presence-result/1"}',
        b'{"schema":"barge.presence-result/1","until_unix_ms":-1}',
        b'{"schema":"barge.presence-result/1","until_unix_ms":"5"}',
    ):
        with pytest.raises(BargeError) as bad:
            protocol.decode_presence_result(body)
        assert bad.value.kind == "unknown_state"


# --- Detection --------------------------------------------------------------------------


def fake_process(proc: Path, pid: int, comm: str, argv: List[str]) -> None:
    pid_dir = proc / str(pid)
    pid_dir.mkdir(parents=True)
    (pid_dir / "comm").write_text(comm + "\n", encoding="utf-8")
    (pid_dir / "cmdline").write_bytes(b"".join(arg.encode() + b"\0" for arg in argv))


def test_no_streaming_process_detects_nothing(tmp_path: Path) -> None:
    proc = tmp_path / "proc"
    fake_process(proc, 1, "systemd", ["/usr/lib/systemd/systemd"])
    fake_process(proc, 40, "steam", ["/home/deck/.local/share/Steam/ubuntu12_32/steam", "-gamepadui"])
    fake_process(proc, 41, "bwrap", ["bwrap", "--args", "com.moonlight_stream.Moonlight"])
    (proc / "self").mkdir()
    (proc / "43").mkdir()  # exited mid-scan: no readable files
    assert detect_streaming(proc) is None


def test_steam_remote_play_client_is_detected_by_path_or_truncated_comm(tmp_path: Path) -> None:
    by_path = tmp_path / "a"
    fake_process(
        by_path, 900, "streaming_clien", ["/home/deck/.local/share/Steam/ubuntu12_64/streaming_client"]
    )
    assert detect_streaming(by_path) == "streaming_client"

    by_comm = tmp_path / "b"
    fake_process(by_comm, 901, "streaming_clien", [])  # cmdline unreadable or empty
    assert detect_streaming(by_comm) == "streaming_client"


def test_moonlight_flatpak_is_detected(tmp_path: Path) -> None:
    proc = tmp_path / "proc"
    fake_process(proc, 2, "flatpak", ["flatpak", "run", "com.moonlight_stream.Moonlight"])
    fake_process(proc, 3, "moonlight", ["/app/bin/moonlight"])
    assert detect_streaming(proc) == "moonlight"


def test_a_missing_proc_root_detects_nothing(tmp_path: Path) -> None:
    assert detect_streaming(tmp_path / "absent") is None


# --- Keeper transitions -----------------------------------------------------------------


def test_streaming_holds_refreshes_then_releases_once() -> None:
    with paired(FakeBarged()) as daemon:

        async def run() -> None:
            detect, recorder = Detector(), Recorder()
            keeper = make_keeper({"pc": target_for("pc", daemon.port)}, detect, recorder)

            await keeper.tick()
            assert paths(daemon) == [] and keeper.view()["until_unix_ms"] is None

            detect.running = "streaming_client"
            await keeper.tick()
            await keeper.tick()
            view = keeper.view()
            assert paths(daemon) == [HOLD, HOLD]
            assert view["streaming"] is True and view["reason"] == "streaming"
            assert view["machine_id"] == "pc" and view["until_unix_ms"] > now_ms()
            assert CLIENT_ID in daemon.holds

            detect.running = None
            await keeper.tick()
            await keeper.tick()
            assert paths(daemon) == [HOLD, HOLD, RELEASE]
            assert keeper.view()["until_unix_ms"] is None and daemon.holds == {}
            assert recorder.errors == []
            assert recorder.info == ["Holding PC (streaming)", "Released the hold on PC"]

        asyncio.run(run())


def test_a_deck_clock_ahead_of_the_pc_still_releases_when_streaming_stops() -> None:
    # barged's expiry comes from the PC's clock; a Deck ten minutes ahead must not
    # mistake a live hold for a lapsed one and skip the release.
    with paired(FakeBarged()) as daemon:

        async def run() -> None:
            detect, recorder = Detector(), Recorder()
            keeper = make_keeper(
                {"pc": target_for("pc", daemon.port)},
                detect,
                recorder,
                clock_ms=lambda: now_ms() + 600_000,
            )
            detect.running = "streaming_client"
            await keeper.tick()
            assert keeper.view()["machine_id"] == "pc"

            detect.running = None
            await keeper.tick()
            assert paths(daemon) == [HOLD, RELEASE] and daemon.holds == {}

        asyncio.run(run())


def test_gaming_toggle_holds_and_off_releases_unless_streaming() -> None:
    with paired(FakeBarged()) as daemon:

        async def run() -> None:
            detect, recorder = Detector(), Recorder()
            keeper = make_keeper({"pc": target_for("pc", daemon.port)}, detect, recorder)

            await keeper.set_gaming(True)
            assert keeper.view()["gaming"] is True and keeper.view()["reason"] == "gaming"
            await keeper.set_gaming(False)
            assert paths(daemon) == [HOLD, RELEASE]

            await keeper.set_gaming(True)
            detect.running = "moonlight"
            await keeper.set_gaming(False)
            # Off while streaming keeps the hold, now for the stream.
            assert paths(daemon)[-1] == HOLD and RELEASE not in paths(daemon)[2:]
            assert keeper.view()["reason"] == "streaming"
            assert daemon.holds[CLIENT_ID]["reason"] == "streaming"

        asyncio.run(run())


def test_a_failing_hold_is_logged_once_and_recovers() -> None:
    with paired(FakeBarged()) as daemon:

        async def run() -> None:
            detect, recorder = Detector(), Recorder()
            changes: List[Dict[str, Any]] = []
            keeper: PresenceKeeper

            async def on_change() -> None:
                changes.append(keeper.view())

            keeper = make_keeper(
                {"pc": target_for("pc", daemon.port)}, detect, recorder, on_change=on_change
            )
            detect.running = "streaming_client"
            daemon.presence_status = 500
            for _ in range(3):
                await keeper.tick()
            assert paths(daemon) == [HOLD, HOLD, HOLD]
            assert len(recorder.errors) == 1
            machine_id, kind, message = recorder.errors[0]
            assert (machine_id, kind) == ("pc", "io") and "presence failed" in message
            assert keeper.view()["error"] == message and keeper.view()["until_unix_ms"] is None

            daemon.presence_status = None
            await keeper.tick()
            assert keeper.view()["error"] is None and keeper.view()["until_unix_ms"] is not None

            daemon.presence_status = 500
            await keeper.tick()
            assert len(recorder.errors) == 2  # a new failure after recovery is logged again
            # The panel heard about each change, not about every repeated failure.
            assert [view["error"] is None for view in changes] == [False, True, False]

        asyncio.run(run())


def test_moving_the_selection_releases_the_old_machine_and_holds_the_new_one() -> None:
    with paired(FakeBarged()) as first, paired(FakeBarged()) as second:

        async def run() -> None:
            detect, recorder = Detector(), Recorder()
            selected = ["den"]
            keeper = make_keeper(
                {"den": target_for("den", first.port), "lounge": target_for("lounge", second.port)},
                detect,
                recorder,
                selected=selected,
            )
            await keeper.set_gaming(True)
            selected[0] = "lounge"
            await keeper.tick()
            assert paths(first) == [HOLD, RELEASE]
            assert paths(second) == [HOLD]
            assert keeper.view()["machine_id"] == "lounge"

        asyncio.run(run())


def test_gaming_turns_off_after_the_deck_slept_past_the_hold() -> None:
    with paired(FakeBarged()) as daemon:

        async def run() -> None:
            detect, recorder = Detector(), Recorder()
            clock = [now_ms()]
            keeper = make_keeper(
                {"pc": target_for("pc", daemon.port)}, detect, recorder, clock_ms=lambda: clock[0]
            )
            await keeper.set_gaming(True)
            clock[0] += 60_000
            await keeper.tick()
            assert keeper.view()["gaming"] is True

            clock[0] += (presence.HOLD_TTL_S + 20) * 1000  # suspended: no tick ran
            await keeper.tick()
            assert keeper.view()["gaming"] is False and keeper.view()["until_unix_ms"] is None
            # The hold had already lapsed on barged, so nothing is sent to release it.
            assert paths(daemon) == [HOLD, HOLD]
            assert "Turned off Gaming: the Deck slept and the hold lapsed" in recorder.info

        asyncio.run(run())


def test_nothing_is_sent_without_a_paired_machine() -> None:
    async def run() -> None:
        detect, recorder = Detector(), Recorder()
        keeper = PresenceKeeper(lambda _machine_id: None, on_error=recorder.error, detect=detect)
        detect.running = "streaming_client"
        await keeper.tick()
        await keeper.set_gaming(True)
        assert keeper.view()["until_unix_ms"] is None and recorder.errors == []

    asyncio.run(run())


def test_the_loop_survives_a_failing_check_and_stop_releases_the_hold() -> None:
    with paired(FakeBarged()) as daemon:

        async def run() -> None:
            recorder = Recorder()
            calls = [0]
            held = asyncio.Event()

            def flaky_detect() -> Optional[str]:
                calls[0] += 1
                if calls[0] == 1:
                    raise RuntimeError("proc vanished")
                return "streaming_client"

            async def on_change() -> None:
                if keeper.view()["until_unix_ms"] is not None:
                    held.set()

            keeper = make_keeper(
                {"pc": target_for("pc", daemon.port)},
                flaky_detect,
                recorder,
                on_change=on_change,
                interval_s=0,
            )
            keeper.start(asyncio.get_running_loop())
            await asyncio.wait_for(held.wait(), timeout=5)
            await keeper.stop()

            assert recorder.errors[0] == ("", "io", "presence hold check failed: proc vanished")
            assert paths(daemon)[0] == HOLD and paths(daemon)[-1] == RELEASE
            assert daemon.holds == {}

        asyncio.run(run())


def test_stop_gives_up_on_a_release_that_does_not_answer_in_time() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as silent:
        silent.bind(("127.0.0.1", 0))
        silent.listen(8)  # accepts connections into the backlog but never answers
        port = int(silent.getsockname()[1])

        async def run() -> None:
            recorder = Recorder()
            keeper = make_keeper({"pc": target_for("pc", port, timeout_s=1.0)}, Detector(), recorder)
            # Pretend a hold is live without asking the silent socket for one.
            keeper._held = presence._Hold("pc", "PC", "gaming", now_ms() + 60_000, now_ms() + 60_000)
            await keeper.stop(release_timeout_s=0.1)
            assert recorder.info == ["Left the presence hold to lapse: barged did not answer in time"]

        asyncio.run(run())


# --- Service wiring ---------------------------------------------------------------------


def make_service(tmp_path: Path, port: int, detect: Detector, *, key: bool = True) -> BargeService:
    store = ConfigStore(tmp_path / "settings")
    machine = MachineConfig.validated(
        machine_id="pc",
        name="PC",
        host="127.0.0.1",
        daemon_port=port,
        mac="",
        client_id=CLIENT_ID,
    )
    store.save(MachinesDocument(machines=(machine,), selected_id="pc"))
    if key:
        store.save_key("pc", KEY_HEX)
    return BargeService(
        store,
        local_transport=NullTransport(),  # type: ignore[arg-type]
        detect_streaming=detect,
    )


def test_service_gaming_toggle_shows_the_hold_and_unload_releases_it(tmp_path: Path) -> None:
    with paired(FakeBarged()) as daemon:

        async def run() -> None:
            svc = make_service(tmp_path, daemon.port, Detector())
            assert svc.snapshot()["presence"]["until_unix_ms"] is None

            res = await svc.set_gaming(True)
            hold = res["state"]["presence"]
            assert res["ok"] is True
            assert hold["gaming"] is True and hold["reason"] == "gaming"
            assert hold["machine_id"] == "pc" and hold["until_unix_ms"] > now_ms()

            await svc.stop()
            assert paths(daemon) == [HOLD, RELEASE] and daemon.holds == {}
            assert svc.snapshot()["presence"]["gaming"] is False

        asyncio.run(run())


def test_service_logs_a_failing_hold_once_in_the_error_log(tmp_path: Path) -> None:
    with paired(FakeBarged()) as daemon:

        async def run() -> None:
            detect = Detector()
            svc = make_service(tmp_path, daemon.port, detect)
            daemon.presence_status = 500
            detect.running = "streaming_client"
            await svc.set_gaming(False)
            await svc.set_gaming(False)
            entries = svc.get_error_log()["entries"]
            assert len(entries) == 1
            assert entries[0]["machine_name"] == "PC" and "presence failed" in entries[0]["message"]
            assert svc.snapshot()["presence"]["error"] == entries[0]["message"]

        asyncio.run(run())


def test_service_does_not_hold_an_unpaired_machine(tmp_path: Path) -> None:
    with paired(FakeBarged()) as daemon:

        async def run() -> None:
            svc = make_service(tmp_path, daemon.port, Detector(), key=False)
            res = await svc.set_gaming(True)
            assert res["state"]["presence"]["until_unix_ms"] is None
            assert daemon.presence_requests == [] and svc.get_error_log()["entries"] == []

        asyncio.run(run())


def test_service_removing_or_unpairing_a_held_machine_releases_first(tmp_path: Path) -> None:
    for action in ("remove_machine", "unpair"):
        with paired(FakeBarged()) as daemon:

            async def run() -> None:
                svc = make_service(tmp_path / action, daemon.port, Detector())
                await svc.set_gaming(True)
                assert daemon.holds != {}

                res = await getattr(svc, action)("pc")
                assert res["ok"] is True
                assert paths(daemon) == [HOLD, RELEASE] and daemon.holds == {}

            asyncio.run(run())
