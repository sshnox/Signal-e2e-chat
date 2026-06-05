// integration-test.mjs — start nothing here; assumes server running on :8080.
// Exercises: publish bundles, X3DH via fetched bundle, PreKey msg, Whisper reply,
// offline queue (send while peer disconnected, then they connect and receive).
import { SignalClient } from './src/client/signal.ts';
import { ServerApi } from './src/client/api.ts';
import WebSocket from 'ws';
import fs from 'fs';

const SERVER = 'http://localhost:8080';
const api = new ServerApi(SERVER);
const DATA = '/tmp/sigtest';
fs.rmSync(DATA, { recursive: true, force: true });

function wsConnect(username, onEnvelope) {
  return new Promise((resolve) => {
    const ws = new WebSocket(`ws://localhost:8080/ws?username=${username}`);
    ws.on('open', () => resolve(ws));
    ws.on('message', (raw) => {
      const f = JSON.parse(raw.toString());
      if (f.type === 'message') onEnvelope(f.envelope);
    });
  });
}

const results = [];
const expect = (label, cond) => { results.push([label, cond]); console.log(`${cond ? '✅' : '❌'} ${label}`); };

async function main() {
  // ── Set up Alice & Bob ──
  const alice = new SignalClient('alice', DATA); alice.init();
  const bob = new SignalClient('bob', DATA); bob.init();

  await api.publishBundle('alice', await alice.buildPublishBundle());
  await api.publishBundle('bob', await bob.buildPublishBundle());
  expect('both bundles published', true);

  // ── Bob connects and listens; Alice will message him ──
  const bobInbox = [];
  const bobWs = await wsConnect('bob', async (env) => {
    const text = await bob.decrypt(env.from, env.msgType, env.ciphertext);
    bobInbox.push(text);
  });

  // ── Alice fetches Bob's bundle, runs PQXDH, sends first (PreKey) message ──
  const bobBundle = await api.fetchBundle('bob');
  await alice.establishSession('bob', bobBundle);
  const m1 = await alice.encrypt('bob', 'hello bob, this is encrypted');
  expect('first message is PreKey type (3)', m1.msgType === 3);

  const aliceWs = await wsConnect('alice', () => {});
  aliceWs.send(JSON.stringify({ type: 'send', to: 'bob', msgType: m1.msgType, ciphertext: m1.ciphertext, ts: Date.now() }));

  await new Promise((r) => setTimeout(r, 400));
  expect('bob received & decrypted PreKey message', bobInbox[0] === 'hello bob, this is encrypted');

  // ── Bob replies (Whisper type), Alice receives ──
  const aliceInbox = [];
  aliceWs.on('message', async (raw) => {
    const f = JSON.parse(raw.toString());
    if (f.type === 'message') aliceInbox.push(await alice.decrypt(f.envelope.from, f.envelope.msgType, f.envelope.ciphertext));
  });
  const r1 = await bob.encrypt('alice', 'hi alice, got your message');
  expect('reply is Whisper type (2)', r1.msgType === 2);
  bobWs.send(JSON.stringify({ type: 'send', to: 'alice', msgType: r1.msgType, ciphertext: r1.ciphertext, ts: Date.now() }));
  await new Promise((r) => setTimeout(r, 400));
  expect('alice received & decrypted reply', aliceInbox[0] === 'hi alice, got your message');

  // ── Ratchet: several rapid messages each way stay correct & ordered ──
  let ok = true;
  for (let i = 0; i < 5; i++) {
    const e = await alice.encrypt('bob', `ratchet-${i}`);
    aliceWs.send(JSON.stringify({ type: 'send', to: 'bob', msgType: e.msgType, ciphertext: e.ciphertext, ts: Date.now() }));
  }
  await new Promise((r) => setTimeout(r, 600));
  for (let i = 0; i < 5; i++) if (bobInbox[1 + i] !== `ratchet-${i}`) ok = false;
  expect('5 ratcheted messages delivered in order', ok);

  // ── Offline queue: Bob disconnects, Alice sends, Bob reconnects and gets it ──
  bobWs.close();
  await new Promise((r) => setTimeout(r, 200));
  const off = await alice.encrypt('bob', 'sent while you were offline');
  aliceWs.send(JSON.stringify({ type: 'send', to: 'bob', msgType: off.msgType, ciphertext: off.ciphertext, ts: Date.now() }));
  await new Promise((r) => setTimeout(r, 200));

  const bobInbox2 = [];
  await wsConnect('bob', async (env) => {
    bobInbox2.push(await bob.decrypt(env.from, env.msgType, env.ciphertext));
  });
  await new Promise((r) => setTimeout(r, 500));
  expect('offline message queued & delivered on reconnect', bobInbox2[0] === 'sent while you were offline');

  // ── Tamper check: flipping a ciphertext byte must fail to decrypt ──
  const t = await alice.encrypt('bob', 'integrity protected');
  const buf = Buffer.from(t.ciphertext, 'base64'); buf[buf.length - 5] ^= 0xff;
  let tamperRejected = false;
  try { await bob.decrypt('alice', t.msgType, buf.toString('base64')); }
  catch { tamperRejected = true; }
  expect('tampered ciphertext rejected (authenticated encryption)', tamperRejected);

  // ── Safety numbers match on both sides ──
  const aliceView = alice.safetyNumber(Buffer.from(bob.identityPublicKey().serialize()).toString('base64'));
  const bobView = bob.safetyNumber(Buffer.from(alice.identityPublicKey().serialize()).toString('base64'));
  expect('safety numbers match on both sides', aliceView === bobView);

  aliceWs.close();
  const passed = results.filter(([, c]) => c).length;
  console.log(`\n${passed}/${results.length} checks passed`);
  process.exit(passed === results.length ? 0 : 1);
}

main().catch((e) => { console.error('test crashed:', e); process.exit(1); });
