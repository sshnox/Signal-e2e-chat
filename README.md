# Signal-style End-to-End Encrypted Chat

A working end-to-end encrypted messenger built on the **official, audited
[`@signalapp/libsignal-client`](https://github.com/signalapp/libsignal)** library.
It implements the real Signal handshake and ratchet:

- **X3DH / PQXDH** key agreement (with a post-quantum Kyber prekey)
- **Double Ratchet** for per-message key rotation
- **Perfect forward secrecy** + **post-compromise security**
- **Authenticated encryption** (tampering is detected and rejected)
- **Safety numbers** to verify contacts out-of-band (MITM protection)

The **server never sees plaintext** — and, importantly, it contains **zero
cryptography and zero libsignal imports**. It is a dumb relay + public-key
directory. That property is structural, not a promise: open `src/server/` and
you'll find nothing that *could* decrypt a message.

---

## Why this architecture (read this first)

True E2E encryption means the crypto runs on the **endpoints**, never the
server. `@signalapp/libsignal-client` is a native Node module (Rust core with
N-API bindings), so the endpoints here are **Node CLI clients**, and the thing
you deploy to Render is the **relay**.

```
   ┌─────────────┐         public keys + ciphertext          ┌─────────────┐
   │  Alice CLI  │  ───────────────────────────────────────► │   Render    │
   │ (libsignal) │  ◄─────────────────────────────────────── │   relay     │
   └─────────────┘                                            │ (no crypto) │
          ▲                                                   └─────────────┘
          │ end-to-end encrypted (server can't read)                 │
          │                                                          ▼
          │                                                   ┌─────────────┐
          └────────────────── via relay ──────────────────►   │   Bob CLI   │
                                                              │ (libsignal) │
                                                              └─────────────┘
```

The server only ever holds: each user's **public** prekey bundle, and a queue
of **opaque ciphertext** envelopes for offline delivery.

---

## What happens cryptographically (the "understand what they do" part)

1. **Identity.** On first run a client generates a long-term **identity key
   pair** (Curve25519) and a random registration id. The private key never
   leaves the machine (stored in `~/.signal-chat/<user>.store.json`).

2. **Prekey bundle (publish).** The client uploads a bundle of **public** keys:
   - identity public key
   - a **signed prekey** (signed by the identity key)
   - a **Kyber prekey** (post-quantum KEM, also signed) — required by PQXDH
   - a batch of **one-time prekeys**

   See `buildPublishBundle()` in `src/client/signal.ts`.

3. **X3DH / PQXDH (session setup).** To message Bob, Alice fetches his bundle.
   The server **pops one one-time prekey** so each new session uses a fresh one.
   `processPreKeyBundle()` performs the multi-DH agreement (identity↔signed,
   ephemeral↔identity, ephemeral↔signed, ephemeral↔one-time) plus the Kyber
   encapsulation, deriving a shared root key — without Bob being online.

4. **Double Ratchet (messaging).** `signalEncrypt()` / `signalDecrypt()` rotate
   a new message key for **every single message**. Alice's first message is a
   **PreKey message** (type `3`) carrying the handshake; once Bob replies, both
   sides switch to **Whisper messages** (type `2`).

5. **Perfect forward secrecy.** Message keys are deleted after use and the
   one-time prekey is consumed (`removePreKey()`), so compromising a device today
   does not decrypt past traffic.

6. **Safety numbers.** `/safety <user>` prints a fingerprint derived from both
   identity keys. If two people see the same number, there's no
   man-in-the-middle. (The derivation here is clearly our own, modeled on
   Signal's concept; it is not Signal's exact wire format.)

> The handshake and ratchet are entirely libsignal's audited implementation.
> This project supplies the *plumbing*: key storage, a transport, and a relay.

---

## Project layout

```
src/
  shared/types.ts     wire-protocol types (all fields are public keys/ciphertext)
  server/
    index.ts          Express + WebSocket relay & key directory (NO crypto)
    store.ts          in-memory bundle store + offline message queues
  client/
    signal.ts         libsignal wrapper: identity, bundles, X3DH, encrypt/decrypt
    stores.ts         the 5 libsignal protocol stores, persisted to a JSON file
    api.ts            HTTP + reconnecting WebSocket transport
    cli.ts            interactive chat REPL
poc.mjs               minimal in-process proof of the handshake + ratchet
integration-test.mjs  full test over the real HTTP/WS protocol (9 checks)
public/index.html     server status page
render.yaml           one-click Render Blueprint
```

---

## Run it locally

Requires **Node 20+**.

```bash
npm install

# terminal 1 — the relay
npm run server                 # listens on http://localhost:8080

# terminal 2 — Alice
USERNAME=alice npm run client

# terminal 3 — Bob
USERNAME=bob npm run client
```

In Alice's window:

```
/to bob
hey bob, this is end-to-end encrypted
/safety bob          # compare this number with Bob's /safety alice
```

Other commands: `/who`, `@user message` (one-off), `/whoami`, `/help`, `/quit`.

### Verify the crypto yourself

```bash
npm run poc          # in-process handshake + ratchet round-trips
# (with the server running in another terminal:)
npm test             # 9 checks incl. tamper rejection + offline queue
```

---

## Deploy the relay to Render

This repo includes `render.yaml`, so you can deploy as a **Blueprint**:

1. Push this folder to a GitHub repo.
2. In Render: **New → Blueprint**, pick the repo. It reads `render.yaml`:
   - build: `npm install`
   - start: `npm start`  (runs `src/server/index.ts`)
   - health check: `/healthz`
3. Deploy. You'll get a URL like `https://your-app.onrender.com`.
   Visiting it shows a live status page.

Or without the Blueprint — **New → Web Service**:
- Build Command: `npm install`
- Start Command: `npm start`
- The server binds `process.env.PORT` automatically.

### Point clients at your deployed relay

```bash
SERVER_URL=https://your-app.onrender.com USERNAME=alice npm run client
SERVER_URL=https://your-app.onrender.com USERNAME=bob   npm run client
```

The client upgrades `https` → `wss` automatically for the WebSocket.

---

## Honest limitations (what a real deployment would add)

This is a faithful, working crypto core, but **not** a hardened production
service. Known gaps, by design, to keep it readable:

- **Server trusts the claimed username.** There's no account auth, so the relay
  can't stop someone from *claiming* to be "alice" to the server. This does **not**
  break E2E confidentiality — message contents are still only decryptable by the
  holder of the right identity key — but it does mean you must verify contacts
  with **safety numbers** to be sure who you're talking to. Real Signal adds
  device authentication on top.
- **In-memory store.** Bundles and queued messages live in RAM. On Render's free
  tier the instance sleeps and loses state; clients re-publish keys on startup.
  Swap `Store` for Postgres/Redis for persistence.
- **Single device per user** (`deviceId = 1`). No multi-device fan-out.
- **No sealed sender, no group messaging, no attachments.** libsignal supports
  these (`sealedSenderEncrypt`, `groupEncrypt`); they're out of scope here.
- **Trust on first use.** The first identity key seen for a contact is trusted;
  a later change is detected (and would fail `isTrustedIdentity`).

---

## Dependencies

- [`@signalapp/libsignal-client`](https://www.npmjs.com/package/@signalapp/libsignal-client) — the audited protocol implementation (pinned to the version this was built and tested against)
- `express`, `ws`, `cors` — relay transport (server)
- `tsx`, `typescript` — run/typecheck TypeScript directly

All crypto is libsignal's. This project deliberately does **not** implement any
primitive itself — that's the whole point of "use audited libs."
