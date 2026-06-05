import express from 'express';
import cors from 'cors';
import http from 'http';
import { WebSocketServer, WebSocket } from 'ws';
import path from 'path';
import { fileURLToPath } from 'url';
import { Store } from './store.js';
import type { PublishedBundle, ClientFrame, ServerFrame, Envelope } from '../shared/types.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

const store = new Store();
const app = express();
app.use(cors());
app.use(express.json({ limit: '256kb' }));

// ── Static landing/status page ───────────────────────────────
app.use(express.static(path.join(__dirname, '..', '..', 'public')));

// ── Health check (Render pings this) ─────────────────────────
app.get('/healthz', (_req, res) => res.json({ ok: true, users: store.listUsers().length }));

// ── Key directory ────────────────────────────────────────────

// Publish (or replace) a prekey bundle. This also "registers" the username.
app.put('/v1/keys/:username', (req, res) => {
  const username = req.params.username.toLowerCase();
  const bundle = req.body as PublishedBundle;

  if (!bundle?.identityKey || !bundle?.signedPreKey || !bundle?.kyberPreKey) {
    return res.status(400).json({ error: 'malformed bundle' });
  }
  store.publishBundle(username, bundle);
  return res.json({ ok: true, oneTimePreKeys: bundle.oneTimePreKeys?.length ?? 0 });
});

// Top up one-time prekeys when a client runs low.
app.post('/v1/keys/:username/onetime', (req, res) => {
  const username = req.params.username.toLowerCase();
  if (!store.hasUser(username)) return res.status(404).json({ error: 'unknown user' });
  const keys = (req.body?.oneTimePreKeys ?? []) as Array<{ id: number; publicKey: string }>;
  store.addOneTimePreKeys(username, keys);
  return res.json({ ok: true, total: store.preKeyCount(username) });
});

// Fetch a bundle to start a session (consumes one one-time prekey).
app.get('/v1/keys/:username', (req, res) => {
  const username = req.params.username.toLowerCase();
  const bundle = store.takeBundle(username);
  if (!bundle) return res.status(404).json({ error: 'unknown user' });
  return res.json(bundle);
});

// Who exists / who's online.
app.get('/v1/users', (_req, res) => {
  res.json({
    users: store.listUsers().map((u) => ({ username: u, online: online.has(u) })),
  });
});

// ── WebSocket relay ──────────────────────────────────────────
const server = http.createServer(app);
const wss = new WebSocketServer({ server, path: '/ws' });

const online = new Map<string, WebSocket>();

function send(ws: WebSocket, frame: ServerFrame) {
  if (ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify(frame));
}

function broadcastPresence(user: string, isOnline: boolean) {
  const frame: ServerFrame = { type: 'presence', user, online: isOnline };
  for (const [, sock] of online) send(sock, frame);
}

wss.on('connection', (ws, req) => {
  const url = new URL(req.url ?? '', 'http://localhost');
  const username = (url.searchParams.get('username') ?? '').toLowerCase();

  if (!username) {
    send(ws, { type: 'error', message: 'username query param required' });
    ws.close();
    return;
  }

  online.set(username, ws);
  broadcastPresence(username, true);

  // Flush any queued (offline) messages immediately.
  for (const env of store.drain(username)) {
    send(ws, { type: 'message', envelope: env });
  }

  ws.on('message', (raw) => {
    let frame: ClientFrame;
    try {
      frame = JSON.parse(raw.toString());
    } catch {
      send(ws, { type: 'error', message: 'invalid json' });
      return;
    }

    if (frame.type === 'ping') {
      send(ws, { type: 'pong' });
      return;
    }

    if (frame.type === 'send') {
      const env: Envelope = {
        from: username,
        to: frame.to.toLowerCase(),
        msgType: frame.msgType,
        ciphertext: frame.ciphertext, // opaque to us
        ts: frame.ts,
      };

      const recipient = online.get(env.to);
      if (recipient) {
        send(recipient, { type: 'message', envelope: env });
      } else {
        store.enqueue(env); // deliver when they reconnect
      }
      send(ws, { type: 'delivered', to: env.to, ts: env.ts });
    }
  });

  ws.on('close', () => {
    if (online.get(username) === ws) {
      online.delete(username);
      broadcastPresence(username, false);
    }
  });
});

const PORT = Number(process.env.PORT) || 8080;
server.listen(PORT, () => {
  console.log(`🔐 Signal-style relay listening on :${PORT}`);
  console.log(`   The server stores only public keys + ciphertext. It cannot read messages.`);
});
