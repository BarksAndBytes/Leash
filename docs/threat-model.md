# Leash threat model

Leash syncs one person's (or one family's) devices with each other, with no server. This document says what
Leash protects, against whom, and where its protection ends. It covers leash-crypto, leash-core, leash-lan
and leash-tor as of phase 5.

## What we protect

| Asset | Why it matters |
| --- | --- |
| App records (trades, calendar events, tasks) | Private data; for the trading app, also the instructions that move money |
| Commands (pause trading, approve an order) | A forged command acts on the user's behalf |
| Membership list | Whoever is on it can read and write everything |
| Device keys (X25519 + Ed25519 per app) | Holding them is being that device |
| Onion service key | Lets the holder impersonate the device's Tor address (but not its Noise identity) |

## Who might attack

| Attacker | Can | Leash's answer |
| --- | --- | --- |
| Someone on the same Wi-Fi | See and change traffic, connect to the listening port, replay old traffic | Every connection is Noise (XX or XXpsk3): encrypted, authenticated, forward-secret. Unknown keys are dropped right after the handshake, before any app data is read. Replayed frames fail the nonce check. |
| Someone who sees the QR code (over a shoulder, in a photo) before it expires | Try to pair first, or pull a new device into their own group | Each code pairs once and expires (default 2 minutes). Both users confirm the check (4 words = 32 bits, or 6-9 digits) before anything is signed: the new device before it sends its key proof, the member before it adds the device. The check comes from the handshake hash after message 2, which the scanner can't steer. With `CheckStyle.None` this protection is gone; apps that choose it say so on screen. |
| Someone who swaps the QR code for their own | Make the scanner connect to them | The scanner checks the peer's Noise key and Ed25519 key against the code, and the check phrase differs. |
| A malicious Tor relay or onion directory | See encrypted Tor traffic, delay or drop it | Tor's own encryption plus Noise end to end. A relay can stop sync (availability) but cannot read or change records. |
| Anyone on the internet | Reach the onion address if they learn it | The onion address is not secret, but connecting needs a member key (XX) or the QR token (XXpsk3). Local listeners refuse public IP addresses. |
| A thief with a locked phone | Read the disk | Keys are stored with the platform's key protection (Android Keystore, Windows DPAPI, owner-only file on the Pi), which the app implements. Not Leash's code. |
| A thief with an unlocked phone, or malware on a member device | Everything that device can do | Out of scope until the device is removed. Any other member can remove it; the removal spreads as devices sync. Entries the stolen device signs that the remover hadn't seen are cancelled, so it can't remove the others or add new devices after the fact. If two devices remove each other at the same time, the one added earlier wins, so the founder should be a device that stays home. |
| A member device that turns hostile | Write records it is allowed to write, try to forge others | Changes are signed by the device that made them, so it can't write as another device. Owned record types (trade orders) accept changes only from their owner. It can still delete or overwrite shared records until removed. |
| Another app on the same computer | Connect to Tor's loopback ports, take over a port, swap the Tor binary | Tor's control port uses SAFECOOKIE authentication, which also proves the port belongs to the Tor this app started; its folder is owner-only. The bundled Tor binary is checked against the packaged bytes before every start. Onion connections still need a member key. |

## What Leash does not protect

- **A compromised member device** can read everything and change anything shared until another member removes it.
- **Metadata on the local network:** that two devices talk, when, and how much. Tor hides this for remote sync.
- **Availability:** anyone on the path can block sync. Leash fails closed: nothing is applied from a broken session.
- **Clock abuse within a day:** a member with a clock up to 24 hours fast can make its edits win conflicts. Changes stamped further ahead are rejected.
- **The check-phrase-free mode:** `CheckStyle.None` trades protection against a photographed QR code for convenience.
- **Key storage and screen lock:** the app's responsibility.
- **Removal is not instant:** a removed device keeps access to devices that haven't yet synced with a member who knows about the removal, though its own actions in that window are cancelled once the removal arrives.
- **Command replay after restart:** the default command ledger is in memory. The trading host must supply a persistent `CommandLedger` so a restart within 10 minutes can't run an order twice.
- **Mutual removal by a senior stolen device:** if the founder itself is stolen, it wins a simultaneous removal fight.

## Design decisions behind this

1. Noise rather than a custom handshake; checked against the official test vectors.
2. One small crypto wrapper over Bouncy Castle; RFC known-answer tests for every primitive.
3. Signatures cover the group ID, so entries can't be replayed into another group; base64 must be canonical, so signed data has exactly one encoding.
4. A removal is permanent for that key pair; a removed device needs new keys to rejoin.
5. Commands carry a random ID, the sender and recipient, and a time; receivers reject anything older or newer than 5 minutes and remember IDs to stop replays.
6. Every parser that reads another device's bytes is fuzzed in CI.

## Review status

- Automated tests: RFC vectors, Noise vectors, pairing, membership, sync, Tor over the real network, fuzzing.
- AI review: an independent review agent with no prior context checked the code; its findings and the fixes are in `docs/review-2026-11.md`.
- **Not yet done:** a review by a human security specialist. Recommended before Leash protects anything beyond the owner's own devices.
