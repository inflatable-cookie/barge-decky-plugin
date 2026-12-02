# Barge Decky Plugin

Control a PC running `barged` from Steam Deck Gaming Mode: see its live
power state, wake it with Wake-on-LAN, and trigger Sleep, Restart, or Shut
down countdowns (or cancel a pending one).

The `barged` HTTP protocol, request signing, Wake-on-LAN format, state
model, and UI wording are owned by [Barge](https://github.com/inflatable-cookie/barge)
— see its [machines design and protocol](https://github.com/inflatable-cookie/barge/blob/main/docs/knowledge/machines.md)
and [app interaction rules](https://github.com/inflatable-cookie/barge/blob/main/docs/knowledge/app.md).
This plugin keeps its Python signing and state model byte-for-byte
compatible with Barge's `barge-machine` reference client.

## What you need

- A Steam Deck with [Decky Loader](https://decky.xyz) installed.
- A PC running `barged`. Follow Barge's [`barged` install guide](https://github.com/inflatable-cookie/barge/blob/main/docs/install-barged.md)
  to install it and put it in LAN mode.

## Discovery and pairing

Discovery and pairing are LAN-only. Open the plugin's Settings page and it
browses `_barged._tcp` over mDNS for nearby machines — tap **Add** on yours.
The plugin shows a six-digit code; approve the matching request on the PC
and the Deck gets its own pairing key, stored owner-only (`0o600`) on the
Deck. If discovery can't see the PC, add it by hand and paste a pairing key
instead.

## Holding the PC while you stream

While the Deck streams from your PC, the plugin keeps a presence hold on the
selected machine so Barge doesn't place builds on it. Every minute it looks
for a running Steam Remote Play client (`streaming_client`) or Moonlight
(`moonlight`) and, if it finds one, refreshes a three-minute hold. When the
stream ends it releases the hold. It can't tell which PC a stream comes from,
so any stream counts as one from the selected machine. Moonlight counts as
streaming whenever it is open.

The **Gaming on <machine>** toggle holds the machine without a stream. It
switches off when the plugin restarts or when the Deck sleeps longer than the
hold. Holding never wakes the PC: while it sleeps, the hold waits until it's
awake.

## Install from a release

1. Download `barge-decky-plugin-v<version>.zip` from the
   [releases page](https://github.com/inflatable-cookie/barge-decky-plugin/releases).
2. On the Deck in Gaming Mode, enable Developer Mode (Quick Access `...` →
   Settings → System, under Decky settings if needed).
3. Use Decky Settings → Developer → Install Plugin from ZIP and pick the zip.

## Build from source

Requires Node.js (v18+), `pnpm` v10 or newer (tested on v12; it reads the overrides and peer rules in `pnpm-workspace.yaml`), and Python 3.9+ (`pytest` for tests).

```bash
pnpm install --frozen-lockfile
pnpm run typecheck
pnpm run build
pnpm run package
```

Backend tests:

```bash
pytest
```

The distributable archive is written to
`out/barge-decky-plugin-v<version>.zip`.

## Status and licence

Pre-1.0: expect rough edges and report them as
[issues](https://github.com/inflatable-cookie/barge-decky-plugin/issues).
MIT — see [LICENSE](LICENSE). It started from the Decky plugin template, whose BSD 3-Clause notice is in [NOTICE](NOTICE).
