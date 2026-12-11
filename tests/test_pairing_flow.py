"""Discovery pairing against a loopback fake barged: approve, deny, expire, address moves."""

from __future__ import annotations

import asyncio
import json
import stat
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from barge_plugin import mdns, pairing, protocol
from barge_plugin.config import ConfigStore, MachineConfig, MachinesDocument
from barge_plugin.errors import BargeError
from barge_plugin.pair_flow import default_client_name
from barge_plugin.service import BargeService
from barge_plugin.transport import DaemonClient
from fake_daemon import FakeBarged
from support import FakeBrowser, NullTransport, ShortTimeoutTransport


def discovered(fake: FakeBarged, address: str = "127.0.0.1") -> mdns.DiscoveredMachine:
    return mdns.DiscoveredMachine(
        id=fake.machine_id,
        name=fake.name,
        mode="lan",
        protocol_version="1",
        address=address,
        port=fake.port,
    )


def build_service(settings: Path, browser: FakeBrowser) -> BargeService:
    return BargeService(
        ConfigStore(settings),
        transport=ShortTimeoutTransport(),  # type: ignore[arg-type]
        local_transport=NullTransport(),  # type: ignore[arg-type]
        browser=browser,
        browse_timeout_s=0.05,
    )


@pytest.mark.parametrize("modern", [False, True], ids=["legacy", "v2"])
def test_pairing_approval_saves_the_key_and_learned_details(tmp_path: Path, modern: bool) -> None:
    async def scenario() -> None:
        with FakeBarged(modern=modern) as fake:
            browser = FakeBrowser()
            browser.machines = [discovered(fake)]
            svc = build_service(tmp_path / "settings", browser)

            found = await svc.discover()
            assert found["ok"] is True
            assert found["state"]["discovered"][0]["id"] == fake.machine_id

            started = await svc.start_pairing(fake.machine_id, "Steam Deck")
            assert started["ok"] is True
            request_id = started["pairing"]["request_id"]
            assert started["pairing"]["status"] == "waiting"
            # The code the Deck shows is the code barged derived for the same exchange.
            assert started["pairing"]["code"] == fake.pending_codes()[request_id]
            pair_posts = [
                path for method, path, _ in fake.requests
                if method == "POST" and path.startswith("/v1/pair")
            ]
            if modern:
                assert pair_posts == ["/v1/pair", f"/v1/pair/{request_id}/reveal"]
            else:
                assert pair_posts == ["/v1/pair", "/v1/pair"]

            still_waiting = await svc.pairing_status()
            assert still_waiting["pairing"]["status"] == "waiting"

            fake.decide(request_id, "approved")
            approved = await svc.pairing_status()
            assert approved["ok"] is True
            assert approved["pairing"]["status"] == "approved"
            assert approved["pairing"]["machine_id"]
            assert approved["state"]["discovered"] == []

            local_id = approved["pairing"]["machine_id"]
            client_id = fake.pending[request_id]["client_id"]
            store = ConfigStore(tmp_path / "settings")
            machine = store.load().get(local_id)
            assert machine is not None
            assert machine.daemon_machine_id == fake.machine_id
            assert machine.client_id == client_id
            assert machine.mac == fake.mac
            assert machine.broadcast == fake.broadcast
            assert machine.host == "127.0.0.1"
            assert machine.daemon_port == fake.port
            if modern:
                assert machine.daemon_pin == protocol.DaemonPin(
                    fake.machine_id, fake.sealing_public_key, pinned_tofu=False,
                )
            else:
                assert machine.daemon_pin is None

            stored_key = store.read_key(local_id)
            assert stored_key is not None
            assert stored_key.hex() == fake.client_keys[client_id].hex()
            key_path = store.key_path(local_id)
            assert stat.S_IMODE(key_path.stat().st_mode) == 0o600

            polls = await svc.poll_once()
            assert polls["machines"][0]["reachable"] is True
            assert polls["phase"] == "awake"
            signed_calls = [
                headers
                for method, path, headers in fake.requests
                if path == "/v1/state" and method == "GET"
            ]
            assert signed_calls[-1].get("x-barge-client-id") == client_id

            snapshot = json.dumps(polls)
            settings = json.dumps(svc.get_settings())
            assert stored_key.hex() not in snapshot
            assert stored_key.hex() not in settings
            assert "lan_key" not in snapshot

    asyncio.run(scenario())


def test_v2_approval_is_refused_until_the_committed_key_is_revealed() -> None:
    with FakeBarged(modern=True) as fake:
        client = DaemonClient.for_lan_unauthenticated("127.0.0.1", fake.port)
        approver_key = b"\x07" * 32
        fake.client_keys["legacy"] = approver_key
        approver = DaemonClient.for_lan("127.0.0.1", fake.port, approver_key)
        keys = pairing.PairingKeyPair.generate()
        committed = client.commit_pair("Steam Deck", pairing.pairing_commitment(keys.public_key))
        assert committed is not None
        request_id = committed.request_id
        assert client.pair_status(request_id).status == "pending"
        assert approver.pending_pairs().requests == []
        with pytest.raises(BargeError, match="has not revealed"):
            approver.approve_pair(request_id)
        assert fake.client_keys == {"legacy": approver_key}
        wrong_key = pairing.PairingKeyPair.generate().public_key_hex()
        with pytest.raises(BargeError, match="does not match commitment"):
            client.reveal_pair(request_id, wrong_key)
        with pytest.raises(BargeError, match="has not revealed"):
            approver.approve_pair(request_id)

        assert client.reveal_pair(request_id, keys.public_key_hex()).status == "pending"
        request = approver.pending_pairs().requests[0]
        assert request.code == keys.derive_v2(
            pairing.parse_public_key(committed.public_key), "client",
        ).code
        assert approver.approve_pair(request_id).request_id == request_id


@pytest.mark.parametrize("fault", ["unsigned", "wrong_id", "missing_sealing_key"])
def test_v2_approval_requires_signed_state_with_the_discovered_identity(
    tmp_path: Path, fault: str,
) -> None:
    async def scenario() -> None:
        with FakeBarged(modern=True) as fake:
            browser = FakeBrowser()
            browser.machines = [discovered(fake)]
            settings = tmp_path / "settings"
            service = build_service(settings, browser)
            await service.discover()
            started = await service.start_pairing(fake.machine_id)
            fake.decide(started["pairing"]["request_id"], "approved")
            if fault == "unsigned":
                fake.sign_responses = False
            elif fault == "wrong_id":
                fake.machine_id = "cd" * 16
            else:
                fake.sealing_public_key = ""

            result = await service.pairing_status()
            assert result["ok"] is False
            assert result["pairing"]["status"] == "failed"
            assert ConfigStore(settings).load().machines == ()
            assert not (settings / "keys").exists()

    asyncio.run(scenario())


def test_v2_pairing_retries_a_transient_state_failure_after_approval(tmp_path: Path) -> None:
    async def scenario() -> None:
        with FakeBarged(modern=True) as fake:
            browser = FakeBrowser()
            browser.machines = [discovered(fake)]
            settings = tmp_path / "settings"
            service = build_service(settings, browser)
            await service.discover()
            started = await service.start_pairing(fake.machine_id)
            fake.decide(started["pairing"]["request_id"], "approved")
            fake.state_status = 503
            pending = await service.pairing_status()
            assert pending["pairing"]["status"] == "waiting"
            assert ConfigStore(settings).load().machines == ()

            fake.state_status = None
            paired = await service.pairing_status()
            assert paired["pairing"]["status"] == "approved"
            assert ConfigStore(settings).load().selected.daemon_pin is not None

    asyncio.run(scenario())


def test_pairing_commit_refusal_does_not_fall_back_for_a_busy_daemon(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def scenario() -> None:
        with FakeBarged(modern=True) as fake:
            monkeypatch.setattr(
                fake, "_start_pair",
                lambda body: (409, fake._error("too_many_pending", "too many pending pairing requests")),
            )
            browser = FakeBrowser()
            browser.machines = [discovered(fake)]
            service = build_service(tmp_path / "settings", browser)
            await service.discover()
            result = await service.start_pairing(fake.machine_id)
            assert result["ok"] is False
            assert "too many pending" in result["error"]
            assert [path for method, path, _ in fake.requests if method == "POST"] == ["/v1/pair"]

    asyncio.run(scenario())


def test_the_deck_names_itself_on_the_pc(monkeypatch: Any) -> None:
    monkeypatch.setattr("barge_plugin.pair_flow.socket.gethostname", lambda: "steamdeck")
    assert default_client_name() == "Steam Deck"

    monkeypatch.setattr("barge_plugin.pair_flow.socket.gethostname", lambda: "gaming-pc")
    assert default_client_name() == "gaming-pc"

    monkeypatch.setattr("barge_plugin.pair_flow.socket.gethostname", lambda: "localhost")
    assert default_client_name() == "Steam Deck"


def test_start_browses_once_and_stops_cleanly(tmp_path: Path) -> None:
    async def scenario() -> None:
        with FakeBarged() as fake:
            browser = FakeBrowser()
            browser.machines = [discovered(fake)]
            svc = build_service(tmp_path / "settings", browser)

            svc.start()
            discovery = svc._discover_task
            assert discovery is not None
            await discovery
            assert browser.calls == 1
            assert [machine["id"] for machine in svc.snapshot()["discovered"]] == [
                fake.machine_id
            ]

            await svc.stop()
            assert svc._poll_task is None
            assert svc._discover_task is None

    asyncio.run(scenario())


def test_denied_pairing_writes_nothing(tmp_path: Path) -> None:
    async def scenario() -> None:
        with FakeBarged() as fake:
            browser = FakeBrowser()
            browser.machines = [discovered(fake)]
            svc = build_service(tmp_path / "settings", browser)
            await svc.discover()
            started = await svc.start_pairing(fake.machine_id)

            fake.decide(started["pairing"]["request_id"], "denied")
            result = await svc.pairing_status()

            assert result["pairing"]["status"] == "denied"
            assert ConfigStore(tmp_path / "settings").load().machines == ()

    asyncio.run(scenario())


def test_expired_pairing_is_reported_and_writes_nothing(tmp_path: Path) -> None:
    async def scenario() -> None:
        with FakeBarged() as fake:
            browser = FakeBrowser()
            browser.machines = [discovered(fake)]
            svc = build_service(tmp_path / "settings", browser)
            await svc.discover()
            started = await svc.start_pairing(fake.machine_id)

            fake.expire(started["pairing"]["request_id"])
            result = await svc.pairing_status()

            assert result["pairing"]["status"] == "expired"
            assert ConfigStore(tmp_path / "settings").load().machines == ()

    asyncio.run(scenario())


def test_pairing_an_unreachable_or_already_paired_machine_is_refused(tmp_path: Path) -> None:
    async def scenario() -> None:
        with FakeBarged() as fake:
            browser = FakeBrowser()
            browser.machines = [discovered(fake)]
            svc = build_service(tmp_path / "settings", browser)
            await svc.discover()
            started = await svc.start_pairing(fake.machine_id)
            fake.decide(started["pairing"]["request_id"], "approved")
            await svc.pairing_status()

            again = await svc.start_pairing(fake.machine_id)
            assert again["ok"] is False
            assert "already paired" in again["error"]

        browser = FakeBrowser()
        browser.machines = [discovered(fake, address="127.0.0.2")]
        svc = build_service(tmp_path / "settings-2", browser)
        await svc.discover()
        with FakeBarged() as other:
            browser.machines = [
                mdns.DiscoveredMachine(
                    id=other.machine_id,
                    name=other.name,
                    mode="lan",
                    protocol_version="1",
                    address="127.0.0.1",
                    port=1,  # nothing listens on the discard port
                )
            ]
            await svc.discover()
            failed = await svc.start_pairing(other.machine_id)
            assert failed["ok"] is False
            assert "unreachable" in failed["error"]

    asyncio.run(scenario())


@pytest.mark.parametrize(
    "candidate", ["confirmed", "unsigned", "wrong_port", "wrong_address", "wrong_id", "wrong_pin"],
)
def test_rediscovery_requires_signed_state_confirming_the_new_endpoint(
    tmp_path: Path, candidate: str,
) -> None:
    async def scenario() -> None:
        with FakeBarged(modern=True) as fake, FakeBarged(modern=True) as moved_fake:
            browser = FakeBrowser()
            browser.machines = [discovered(fake)]
            svc = build_service(tmp_path / "settings", browser)
            await svc.discover()
            started = await svc.start_pairing(fake.machine_id)
            fake.decide(started["pairing"]["request_id"], "approved")
            approved = await svc.pairing_status()
            local_id = approved["pairing"]["machine_id"]
            store = ConfigStore(tmp_path / "settings")
            key_before = store.read_key(local_id)
            moved_fake.client_keys.update(fake.client_keys)
            browser.machines = [discovered(moved_fake)]
            if candidate == "unsigned":
                moved_fake.sign_responses = False
            elif candidate == "wrong_port":
                moved_fake.lan_endpoint = f"127.0.0.1:{fake.port}"
            elif candidate == "wrong_address":
                moved_fake.lan_endpoint = f"127.0.0.2:{moved_fake.port}"
            elif candidate == "wrong_id":
                moved_fake.machine_id = "cd" * 16
            elif candidate == "wrong_pin":
                moved_fake.sealing_public_key = "33" * 32
            found = await svc.discover()

            machine = store.load().get(local_id)
            assert machine is not None
            assert machine.daemon_port == (moved_fake.port if candidate == "confirmed" else fake.port)
            assert machine.daemon_machine_id == fake.machine_id
            assert store.read_key(local_id) == key_before
            assert found["state"]["discovered"] == []
            assert any(path == "/v1/state" for _, path, _ in moved_fake.requests)

    asyncio.run(scenario())


@pytest.mark.parametrize("host", ["192.0.2.55", "PC.Local."])
def test_legacy_machine_is_hidden_by_address_or_hostname(tmp_path: Path, host: str) -> None:
    async def scenario() -> None:
        store = ConfigStore(tmp_path / "settings")
        saved = MachineConfig.validated(
            machine_id="pc", name="pc", host=host, mac="",
        )
        store.save(MachinesDocument(machines=(saved,), selected_id=saved.id))
        browser = FakeBrowser()
        browser.machines = [
            mdns.DiscoveredMachine(
                id="ab" * 16,
                name="Living Room PC",
                mode="lan",
                protocol_version="1",
                address="192.0.2.55",
                port=9788,
                hostname="pc.local",
            )
        ]
        svc = build_service(tmp_path / "settings", browser)

        result = await svc.discover()

        assert result["state"]["discovered"] == []
        assert store.load().machines == (saved,)

    asyncio.run(scenario())


@pytest.mark.parametrize("same_advertised_id", [True, False])
def test_discovery_uses_reported_mac_for_display_without_following_the_endpoint(
    tmp_path: Path, same_advertised_id: bool,
) -> None:
    async def scenario() -> None:
        with FakeBarged() as fake:
            store = ConfigStore(tmp_path / "settings")
            saved = MachineConfig.validated(
                machine_id="pc", name="pc", host="127.0.0.2",
                daemon_port=fake.port, mac=fake.mac,
            )
            store.save(MachinesDocument(machines=(saved,), selected_id=saved.id))
            key = bytes.fromhex("22" * 32)
            fake.client_keys["legacy"] = key
            store.save_key(saved.id, key.hex())
            browser = FakeBrowser()
            advertisement = discovered(fake)
            if not same_advertised_id:
                advertisement = replace(advertisement, id="cd" * 16)
            browser.machines = [advertisement]
            svc = build_service(tmp_path / "settings", browser)

            result = await svc.discover()

            assert store.read_key(saved.id) == key
            if same_advertised_id:
                assert result["state"]["discovered"] == []
            else:
                assert result["state"]["discovered"] == [advertisement.to_dict()]
            assert store.load().machines == (saved,)

    asyncio.run(scenario())


def test_first_signed_state_pins_an_existing_pairing_across_restarts(tmp_path: Path) -> None:
    async def scenario() -> None:
        with FakeBarged(modern=True) as fake:
            settings = tmp_path / "settings"
            store = ConfigStore(settings)
            saved = MachineConfig.validated(
                machine_id="pc", name="pc", host="127.0.0.1", daemon_port=fake.port, mac="",
            )
            store.save(MachinesDocument(machines=(saved,), selected_id=saved.id))
            key = bytes.fromhex("22" * 32)
            fake.client_keys["legacy"] = key
            store.save_key(saved.id, key.hex())
            service = build_service(settings, FakeBrowser())
            fake.sign_responses = False

            assert (await service.poll_once())["reachable"] is True
            assert store.load().selected.daemon_pin is None
            fake.sign_responses = True
            assert (await service.poll_once())["reachable"] is True
            pin = protocol.DaemonPin(fake.machine_id, fake.sealing_public_key, pinned_tofu=True)
            assert store.load().selected.daemon_pin == pin
            saved_json = json.loads((settings / "machines.json").read_text())
            assert saved_json["machines"][0]["daemon_pin"]["pinned_tofu"] is True
            assert key.hex() not in (settings / "machines.json").read_text()

            service = build_service(settings, FakeBrowser())
            fake.sign_responses = False
            refused = await service.poll_once()
            assert "invalid daemon response authentication" in refused["error"]
            fake.sign_responses = True
            fake.sealing_public_key = "33" * 32
            refused = await service.poll_once()
            assert "sealing key differs from its stored pin" in refused["error"]
            assert store.load().selected.daemon_pin == pin

    asyncio.run(scenario())


@pytest.mark.parametrize("rotate_sealing_key", [True, False], ids=["rotation", "tofu"])
def test_repair_saved_machine_keeps_settings_and_refreshes_pin(
    tmp_path: Path, rotate_sealing_key: bool,
) -> None:
    async def scenario() -> None:
        with FakeBarged(modern=True) as fake:
            store = ConfigStore(tmp_path)
            initial_pin = (
                protocol.DaemonPin(fake.machine_id, fake.sealing_public_key, pinned_tofu=False)
                if rotate_sealing_key else None
            )
            saved = MachineConfig.validated(
                machine_id="custom-pc", name="Custom-PC", host="127.0.0.1", daemon_port=fake.port,
                mac="00:11:22:33:44:aa", broadcast="192.0.2.127", wol_port=7, delay_s=35,
                daemon_machine_id=fake.machine_id, client_id="legacy", daemon_pin=initial_pin,
                tailscale_name="pc.tail0000.ts.net", last_path="lan",
            )
            other = MachineConfig.validated(
                machine_id="other", name="Other", host="127.0.0.1", mac="",
            )
            store.save(MachinesDocument(machines=(saved, other), selected_id=other.id))
            key = b"\x22" * 32
            fake.client_keys["legacy"] = key
            store.save_key(saved.id, key.hex())
            service = build_service(tmp_path, FakeBrowser())
            await service.poll_once()
            before = store.load().get(saved.id)
            assert before is not None and before.daemon_pin is not None
            assert before.daemon_pin.pinned_tofu is not rotate_sealing_key

            already_paired = await service.start_saved_pairing(saved.id)
            assert already_paired["ok"] is False
            assert "already paired" in already_paired["error"]
            assert not fake.pending
            if rotate_sealing_key:
                fake.sealing_public_key = "33" * 32
                await service.poll_once()
                assert any(
                    entry["machine_id"] == saved.id and "sealing key differs" in entry["message"]
                    for entry in service.get_error_log()["entries"]
                )

            assert (await service.unpair(saved.id))["ok"]
            assert store.load().get(saved.id) == before
            assert store.read_key(saved.id) is None

            started = await service.start_saved_pairing(saved.id)
            assert started["ok"], started.get("error")
            assert started["state"]["discovered"] == []
            request_id = started["pairing"]["request_id"]
            assert started["pairing"]["code"] == fake.pending_codes()[request_id]
            assert started["pairing"]["name"] == saved.name
            fake.decide(request_id, "approved", "fresh-client")

            result = await service.pairing_status()
            assert result["pairing"]["status"] == "approved"
            assert result["pairing"]["machine_id"] == saved.id
            pin = protocol.DaemonPin(fake.machine_id, fake.sealing_public_key, pinned_tofu=False)
            assert store.load() == MachinesDocument(
                machines=(replace(before, client_id="fresh-client", daemon_pin=pin), other),
                selected_id=other.id,
            )
            assert store.read_key(saved.id) == fake.client_keys["fresh-client"] != key
            checked = await service.poll_once()
            assert next(machine for machine in checked["machines"] if machine["id"] == saved.id)["reachable"]

    asyncio.run(scenario())


@pytest.mark.parametrize("case", ["legacy", "different_id", "removed"])
def test_repair_saved_machine_refuses_to_replace_the_registration(
    tmp_path: Path, case: str,
) -> None:
    async def scenario() -> None:
        with FakeBarged(modern=case != "legacy") as fake:
            store = ConfigStore(tmp_path)
            saved_id = "ab" * 16
            pin = protocol.DaemonPin(saved_id, "22" * 32, pinned_tofu=True)
            saved = MachineConfig.validated(
                machine_id="pc", name="Saved-PC", host="127.0.0.1", daemon_port=fake.port,
                mac="", daemon_machine_id=saved_id, daemon_pin=pin,
            )
            store.save(MachinesDocument(machines=(saved,), selected_id=saved.id))
            service = build_service(tmp_path, FakeBrowser())
            if case == "different_id":
                fake.machine_id = "cd" * 16

            started = await service.start_saved_pairing(saved.id)
            if case == "legacy":
                assert started["ok"] is False
                assert "requires commit-reveal pairing" in started["error"]
                assert [path for method, path, _ in fake.requests if method == "POST"] == [
                    "/v1/pair",
                ]
                assert not fake.pending
                assert store.load().get(saved.id) == saved
            else:
                assert started["ok"], started.get("error")
                if case == "removed":
                    assert (await service.remove_machine(saved.id))["ok"]
                fake.decide(started["pairing"]["request_id"], "approved")
                result = await service.pairing_status()
                assert result["pairing"]["status"] == "failed"
                if case == "different_id":
                    assert "different machine ID" in result["error"]
                    assert store.load().get(saved.id) == saved
                else:
                    assert "settings changed during pairing" in result["error"]
                    assert store.load().machines == ()
            assert store.read_key(saved.id) is None

    asyncio.run(scenario())


def test_state_fills_missing_details_and_preserves_configured_ones(tmp_path: Path) -> None:
    async def scenario() -> None:
        with FakeBarged() as fake:
            store = ConfigStore(tmp_path / "settings")
            saved = MachineConfig.validated(
                machine_id="pc", name="pc", host="127.0.0.1",
                daemon_port=fake.port, mac="",
            )
            store.save(MachinesDocument(machines=(saved,), selected_id=saved.id))
            key = bytes.fromhex("22" * 32)
            fake.client_keys["legacy"] = key
            store.save_key(saved.id, key.hex())
            svc = build_service(tmp_path / "settings", FakeBrowser())

            learned = await svc.poll_once()
            expected = replace(
                saved,
                daemon_machine_id=fake.machine_id,
                mac=fake.mac,
                broadcast=fake.broadcast,
                last_path="lan",
            )
            assert learned["reachable"] is True
            assert store.load().machines == (expected,)

            fake.mac = "00:11:22:33:44:ee"
            fake.broadcast = "192.0.2.255"
            await svc.poll_once()
            assert store.load().machines == (expected,)

            fake.machine_id = "cd" * 16
            refused = await svc.poll_once()
            assert refused["error"] == "barged reported a different machine ID"
            assert store.load().machines == (expected,)

    asyncio.run(scenario())


def test_discovery_failure_is_reported_without_losing_the_machine_list(tmp_path: Path) -> None:
    async def scenario() -> None:
        browser = FakeBrowser()
        browser.error = BargeError("io", "cannot bind mDNS socket: address in use")
        svc = build_service(tmp_path / "settings", browser)

        result = await svc.discover()

        assert result["ok"] is False
        assert "cannot bind" in result["error"]
        assert result["state"]["discover_error"] == browser.error.message
        assert result["state"]["discovered"] == []
        assert svc.get_error_log()["entries"] == []

    asyncio.run(scenario())


def test_clients_are_listed_and_revoked_with_the_machines_key(tmp_path: Path) -> None:
    async def scenario() -> None:
        with FakeBarged() as fake:
            browser = FakeBrowser()
            browser.machines = [discovered(fake)]
            svc = build_service(tmp_path / "settings", browser)
            await svc.discover()
            started = await svc.start_pairing(fake.machine_id)
            fake.decide(started["pairing"]["request_id"], "approved")
            approved = await svc.pairing_status()
            local_id = approved["pairing"]["machine_id"]
            client_id = fake.pending[started["pairing"]["request_id"]]["client_id"]

            listed = await svc.get_clients(local_id)
            assert listed["ok"] is True
            assert [(item["id"], item["this_deck"]) for item in listed["clients"]] == [
                (client_id, True)
            ]

            revoked = await svc.revoke_client(client_id, local_id)
            assert revoked["ok"] is True
            assert revoked["revoked_is_this_deck"] is True
            assert revoked["clients"] == []
            assert fake.clients == {}
            assert client_id not in fake.client_keys
            assert [
                method for method, path, _headers in fake.requests
                if path == "/v1/clients" and method == "GET"
            ] == ["GET"]

            unpaired = await svc.get_clients("missing-machine")
            assert unpaired["ok"] is False

    asyncio.run(scenario())


def test_pairing_state_never_exposes_the_derived_key(tmp_path: Path) -> None:
    async def scenario() -> None:
        with FakeBarged() as fake:
            browser = FakeBrowser()
            browser.machines = [discovered(fake)]
            svc = build_service(tmp_path / "settings", browser)
            await svc.discover()
            started = await svc.start_pairing(fake.machine_id)
            assert started["ok"] is True

            payload = json.dumps(started)
            session = svc._pair_flow.session
            assert session is not None
            assert session.derived.key.hex() not in payload
            assert session.derived.key not in payload.encode()

    asyncio.run(scenario())


def test_start_pairing_rejects_an_unknown_discovery_id(tmp_path: Path) -> None:
    async def scenario() -> None:
        browser = FakeBrowser()
        svc = build_service(tmp_path / "settings", browser)
        await svc.discover()

        result = await svc.start_pairing("not-a-machine-id")

        assert result["ok"] is False
        assert "valid discovery id" in result["error"]

    asyncio.run(scenario())
