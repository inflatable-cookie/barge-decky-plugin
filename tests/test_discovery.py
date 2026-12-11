"""Matching discovery answers to configured machines, and display names."""

from __future__ import annotations

import pytest

from barge_plugin import discovery, mdns
from barge_plugin.config import MachineConfig, MachinesDocument

MACHINE_A = "aa" * 16
MACHINE_B = "bb" * 16
MATCHING_MAC = "00:11:22:33:44:ff"


def machine(
    machine_id: str,
    *,
    daemon_machine_id: str = "",
    host: str = "192.0.2.10",
    port: int = 9777,
    mac: str = "",
) -> MachineConfig:
    return MachineConfig.validated(
        machine_id=machine_id,
        name=machine_id,
        host=host,
        daemon_port=port,
        mac=mac,
        daemon_machine_id=daemon_machine_id,
    )


def found(
    daemon_id: str,
    *,
    address: str = "192.0.2.10",
    port: int = 9777,
    hostname: str = "",
    mac: str = "",
) -> mdns.DiscoveredMachine:
    return mdns.DiscoveredMachine(
        id=daemon_id,
        name="Living Room PC",
        mode="lan",
        protocol_version="1",
        address=address,
        port=port,
        hostname=hostname,
        mac=mac,
    )


@pytest.mark.parametrize("strongest", ["hostname", "address", "mac", "id"])
def test_matching_priority_and_route_candidate_requires_daemon_id(strongest: str) -> None:
    candidates = {
        "hostname": machine("hostname", host="PC.Local."),
        "address": machine("address", host="192.0.2.50"),
        "mac": machine("mac", host="192.0.2.51", mac=MATCHING_MAC),
        "id": machine("id", daemon_machine_id=MACHINE_A),
    }
    machines = tuple(candidates.values())[: list(candidates).index(strongest) + 1]
    doc = MachinesDocument(machines=machines, selected_id="hostname")
    advertisement = found(
        MACHINE_A, address="192.0.2.50", port=9788, hostname="pc.local", mac=MATCHING_MAC,
    )

    assert discovery.match_machine(doc, advertisement) == candidates[strongest]
    expected = [(candidates["id"], advertisement)] if strongest == "id" else []
    assert discovery.route_candidates(doc, [advertisement]) == expected


def test_unchanged_endpoint_is_not_a_route_candidate() -> None:
    doc = MachinesDocument(machines=(machine("pc", daemon_machine_id=MACHINE_A),))
    assert discovery.route_candidates(doc, [found(MACHINE_A)]) == []


def test_conflicting_id_rules_out_weaker_matches() -> None:
    saved = machine("pc", daemon_machine_id=MACHINE_A, mac=MATCHING_MAC)
    doc = MachinesDocument(machines=(saved,))
    advertisement = found(MACHINE_B, mac=MATCHING_MAC, port=9788)

    assert discovery.match_machine(doc, advertisement) is None
    assert discovery.route_candidates(doc, [advertisement]) == []


def test_conflicting_advertisements_do_not_form_a_route_candidate() -> None:
    saved = machine("pc", daemon_machine_id=MACHINE_A)
    doc = MachinesDocument(machines=(saved,))
    first = found(MACHINE_A, port=9788)
    second = found(MACHINE_A, address="192.0.2.51")
    assert discovery.route_candidates(doc, [first, first]) == [(saved, first)]
    assert discovery.route_candidates(doc, [first, second]) == []


def test_unique_display_name_makes_a_daemon_name_acceptable() -> None:
    doc = MachinesDocument(machines=(machine("pc"),))
    assert discovery.unique_display_name(doc, "Living room PC") == "living-room-pc"
    assert discovery.unique_display_name(doc, "pc") == "pc-2"
    assert discovery.unique_display_name(doc, "PC") == "PC-2"
