# Leash

Pair your own devices by QR code and keep an app's data in sync between them, with no central server.
Shared by I-literally-quant-even, Family Calendar, Project-planner (Kotlin rewrite) and Thornberry.

Licence: Apache-2.0.

## Modules

| Module | What it does |
| --- | --- |
| `leash-crypto` | The only code that touches Bouncy Castle: X25519, Ed25519, ChaCha20-Poly1305, BLAKE2s, HMAC, Noise HKDF |
| `leash-core` | Noise XX / XXpsk3 handshake, encrypted channel, QR codes, check phrase, membership log, pairing, member sessions, sync engine |
| `leash-lan` | TCP on the local network (private addresses only: 10/8, 172.16/12, 192.168/16; 100.64/10 for Tailscale is opt-in) |
| `leash-tor` | Starts a Tor binary, publishes an onion service per app, connects to other devices' onions over SOCKS5 |

Plain Kotlin/JVM, Java 17 bytecode, so the same jars run on Android, Windows and the Raspberry Pi.

## How it fits together

1. **Identity:** each device has an X25519 key (for Noise) and an Ed25519 key (for signatures) per app: `DeviceIdentity.generate("Phone")`.
2. **Group:** the first device founds a group: `MembershipLog.found(identity)`. The log is a causal graph of signed entries (add, remove, rename) any member can merge. Make a device that stays home the founder: it wins simultaneous removal conflicts.
3. **Pairing:** a device shows `Pairing.newCode(...).encode()` as a QR code; the other scans it and both run `Pairing.host` / `Pairing.scan` over a `Link`. The handshake is `Noise_XXpsk3_25519_ChaChaPoly_BLAKE2s` keyed by the QR's one-time token. Both users confirm a check (4 words, 6-9 digits, or none, per app); each code pairs once.
4. **Sessions:** paired devices reconnect with `MemberSession.open` (plain Noise XX); strangers are dropped right after the handshake.
5. **Sync:** the app implements `SyncAdapter`, calls `SyncEngine.record(type, id, json)` for local changes and `syncOver(channel, peer, initiator)` to exchange. Changes are signed by the device that made them, so they can be forwarded through other devices; types can be owned by one device; commands carry results back.
6. **Per-field merging:** declare a type with `RecordType.perField("project")` and write it with `recordFields(type, id, mapOf("status" to JsonPrimitive("Done")))`. Each field keeps the clock of its last edit, so edits to different fields on different devices both survive, the later edit wins per field, and a delete always wins. Read values with `FieldRecord.values(change.body)`.
7. **Keeping the log:** `FileChangeStore(file, codec)` keeps the change log in one append-only file, each frame sealed by your `StoreCodec` (encrypt it with the app's own key). A frame cut short by a crash is dropped; damage elsewhere throws `StoreCorruptException`. The file is compacted atomically as it grows.

## Tests

`./gradlew check` runs on Linux and Windows in CI:

- RFC known-answer tests for every primitive (values cross-checked with Python's `cryptography`)
- Official Noise test vectors (cacophony) for XX and XXpsk3
- Pairing: invite, join, wrong token, rejected check, expired code, no-check mode, over loopback TCP
- Membership: removal cascades, mutual removal, forged and cross-group entries
- Sync: offline edits, deletes, forwarding through a third device, owned types, merge functions, commands, stale commands, tampered changes, removal spreading
- Per-field merging: different fields on two devices, same field, a newer record that missed an edit, deletes winning, random edits converging on three devices
- File change store: reopen, crash-cut frame, damaged frame, pruning and compaction, sealed frames

## Tor binaries

Leash never downloads Tor. Each app supplies the binary (all BSD-3-clause; CI checks the declared licences):

| Platform | Binary |
| --- | --- |
| Android | `info.guardianproject:tor-android` → `libtor.so` in `nativeLibraryDir` (set `useLegacyPackaging = true`) |
| Windows | `runtimeOnly("org.briarproject:tor-windows:0.4.9.15")` → `BundledTor.extract(dir)` |
| Raspberry Pi / Linux | `org.briarproject:tor-linux` via `BundledTor`, or the distribution's `tor` package |

A new onion service can take a few minutes to become reachable; show its QR code once `TorTransport.listen` returns, and save `OnionService.privateKey` to keep the same address.

## Security

- [Threat model](docs/threat-model.md)
- [Review findings and fixes](docs/review-2026-11.md) (AI review; a human specialist review is still recommended)
- CI fuzzes every parser at 50x the normal iterations with a new seed on every run, and pairs two devices over the real Tor network with both the system and the bundled Tor.

## Not done yet

- Persistent `CommandLedger`, Maven Central publishing, large-file transfer (phase 6).
- Per-field merging is opt-in per type (`RecordType.perField`); plain types stay whole-record last-writer-wins.

## Releasing

Change the number in `VERSION` (for example `0.2.0` → `0.3.0`) in a pull request and merge it. CI tests and builds everything, then creates the `v<version>` tag and the GitHub release with the files attached. Merges that don't touch `VERSION` don't release, and a version that's already released is skipped. You can do the whole thing from GitHub's website or app.
