# Leash

Pair your own devices by QR code and keep an app's data in sync between them, with no central server.
Shared by I-literally-quant-even, Family Calendar, Project-planner (Kotlin rewrite) and Thornberry.

Licence: Apache-2.0.

## Modules

| Module | What it does |
| --- | --- |
| `leash-crypto` | The only code that touches Bouncy Castle: X25519, Ed25519, ChaCha20-Poly1305, BLAKE2s, HMAC, Noise HKDF |
| `leash-core` | Noise XX / XXpsk3 handshake, encrypted channel, QR codes, check phrase, membership log, pairing, member sessions, sync engine |
| `leash-lan` | TCP on the local network (private addresses only: 10/8, 172.16/12, 192.168/16, 100.64/10) |
| `leash-tor` | Not started (phase 4) |

Plain Kotlin/JVM, Java 17 bytecode, so the same jars run on Android, Windows and the Raspberry Pi.

## How it fits together

1. **Identity:** each device has an X25519 key (for Noise) and an Ed25519 key (for signatures) per app: `DeviceIdentity.generate("Phone")`.
2. **Group:** the first device founds a group: `MembershipLog.found(identity)`. The log is a set of signed entries (add, remove, rename) any member can merge.
3. **Pairing:** a device shows `Pairing.newCode(...).encode()` as a QR code; the other scans it and both run `Pairing.host` / `Pairing.scan` over a `Link`. The handshake is `Noise_XXpsk3_25519_ChaChaPoly_BLAKE2s` keyed by the QR's one-time token. The member confirms a check (4 words, a number, or none, per app).
4. **Sessions:** paired devices reconnect with `MemberSession.open` (plain Noise XX); strangers are dropped right after the handshake.
5. **Sync:** the app implements `SyncAdapter`, calls `SyncEngine.record(type, id, json)` for local changes and `syncOver(channel, peer, initiator)` to exchange. Changes are signed by the device that made them, so they can be forwarded through other devices; types can be owned by one device; commands carry results back.

## Tests

`./gradlew check` runs on Linux and Windows in CI:

- RFC known-answer tests for every primitive (values cross-checked with Python's `cryptography`)
- Official Noise test vectors (cacophony) for XX and XXpsk3
- Pairing: invite, join, wrong token, rejected check, expired code, no-check mode, over loopback TCP
- Membership: removal cascades, mutual removal, forged and cross-group entries
- Sync: offline edits, deletes, forwarding through a third device, owned types, merge functions, commands, stale commands, tampered changes, removal spreading

## Not done yet

- `leash-tor` (phase 4), persistent `ChangeStore` (SQLite), Maven Central publishing, fuzzing and the independent review (phase 5), large-file transfer (phase 6).
- Conflict resolution is whole-record last-writer-wins plus optional merge functions; the spec's per-field default is still to come.
