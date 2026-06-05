import readline from 'readline';
import os from 'os';
import path from 'path';
import { SignalClient } from './signal.js';
import { ServerApi, RealtimeSocket } from './api.js';
import type { ServerFrame } from '../shared/types.js';

// ── ANSI helpers ─────────────────────────────────────────────
const c = {
  dim: (s: string) => `\x1b[2m${s}\x1b[0m`,
  green: (s: string) => `\x1b[32m${s}\x1b[0m`,
  cyan: (s: string) => `\x1b[36m${s}\x1b[0m`,
  yellow: (s: string) => `\x1b[33m${s}\x1b[0m`,
  red: (s: string) => `\x1b[31m${s}\x1b[0m`,
  bold: (s: string) => `\x1b[1m${s}\x1b[0m`,
};

const SERVER = process.env.SERVER_URL || 'http://localhost:8080';
const USERNAME = (process.env.USERNAME || process.argv[2] || '').toLowerCase();
const DATA_DIR = process.env.DATA_DIR || path.join(os.homedir(), '.signal-chat');

if (!USERNAME) {
  console.error('Usage: USERNAME=alice npm run client   (or: npm run client -- alice)');
  console.error('Optional: SERVER_URL=https://your-app.onrender.com');
  process.exit(1);
}

const api = new ServerApi(SERVER);
const client = new SignalClient(USERNAME, DATA_DIR);

let currentPeer: string | null = null;
const peerIdentityCache = new Map<string, string>(); // peer -> identityKey b64 (for safety number)

const rl = readline.createInterface({ input: process.stdin, output: process.stdout, prompt: '' });

function log(line = '') {
  // print above the prompt cleanly
  readline.cursorTo(process.stdout, 0);
  readline.clearLine(process.stdout, 0);
  process.stdout.write(line + '\n');
  rl.prompt(true);
}

function setPrompt() {
  rl.setPrompt(currentPeer ? c.cyan(`${USERNAME}→${currentPeer}> `) : c.cyan(`${USERNAME}> `));
}

// ── Incoming frames ──────────────────────────────────────────
async function handleFrame(f: ServerFrame) {
  switch (f.type) {
    case 'message': {
      const { from, msgType, ciphertext } = f.envelope;
      try {
        const text = await client.decrypt(from, msgType, ciphertext);
        log(`${c.green(from + '>')} ${text}`);
      } catch (e: any) {
        log(c.red(`[failed to decrypt from ${from}: ${e.message}]`));
      }
      break;
    }
    case 'delivered':
      // could show a ✓; keep quiet to avoid noise
      break;
    case 'presence':
      if (f.user !== USERNAME) log(c.dim(`• ${f.user} is now ${f.online ? 'online' : 'offline'}`));
      break;
    case 'error':
      log(c.red(`[server] ${f.message}`));
      break;
  }
}

// ── Ensure a session exists before sending ───────────────────
async function ensureSession(peer: string): Promise<boolean> {
  if (await client.hasSession(peer)) return true;
  const fb = await api.fetchBundle(peer);
  if (!fb) { log(c.red(`No such user "${peer}" (have they registered?)`)); return false; }
  peerIdentityCache.set(peer, fb.identityKey);
  await client.establishSession(peer, fb);
  log(c.dim(`[established encrypted session with ${peer}]`));
  return true;
}

async function sendTo(peer: string, text: string) {
  if (!(await ensureSession(peer))) return;
  const { ciphertext, msgType } = await client.encrypt(peer, text);
  socket.send({ type: 'send', to: peer, msgType, ciphertext, ts: Date.now() });
}

// ── Commands ─────────────────────────────────────────────────
async function handleCommand(line: string) {
  const [cmd, ...rest] = line.slice(1).split(' ');
  const arg = rest.join(' ').trim();

  switch (cmd) {
    case 'help':
      log([
        c.bold('Commands:'),
        '  /to <user>        set who you are chatting with (then just type)',
        '  @user <message>   send a one-off message to <user>',
        '  /who              list registered users and who is online',
        '  /safety <user>    show the safety number to verify out-of-band',
        '  /whoami           show your username + identity fingerprint',
        '  /quit             exit',
      ].join('\n'));
      break;
    case 'to':
      if (!arg) { log(c.red('usage: /to <user>')); break; }
      if (arg === USERNAME) { log(c.red("you can't chat with yourself")); break; }
      currentPeer = arg.toLowerCase();
      await ensureSession(currentPeer);
      setPrompt();
      break;
    case 'who': {
      const users = await api.listUsers();
      if (!users.length) { log(c.dim('(no users registered yet)')); break; }
      log(c.bold('Users:'));
      for (const u of users) {
        const me = u.username === USERNAME ? c.dim(' (you)') : '';
        log(`  ${u.online ? c.green('●') : c.dim('○')} ${u.username}${me}`);
      }
      break;
    }
    case 'safety': {
      const peer = (arg || currentPeer || '').toLowerCase();
      if (!peer) { log(c.red('usage: /safety <user>')); break; }
      let idKey = peerIdentityCache.get(peer);
      if (!idKey) {
        const fb = await api.fetchBundle(peer);
        if (!fb) { log(c.red(`no such user ${peer}`)); break; }
        idKey = fb.identityKey;
        peerIdentityCache.set(peer, idKey);
      }
      log(c.bold(`Safety number with ${peer}:`));
      log(c.yellow(client.safetyNumber(idKey)));
      log(c.dim('Both of you should see the SAME number. Compare it via a trusted channel.'));
      break;
    }
    case 'whoami': {
      const fp = Buffer.from(client.identityPublicKey().serialize()).toString('hex');
      log(`${c.bold('username:')} ${USERNAME}`);
      log(`${c.bold('identity key:')} ${c.dim(fp)}`);
      break;
    }
    case 'quit':
    case 'exit':
      cleanupAndExit();
      break;
    default:
      log(c.red(`unknown command /${cmd} (try /help)`));
  }
}

// ── Main loop ────────────────────────────────────────────────
let socket: RealtimeSocket;
let ready = false;
const pendingLines: string[] = [];

async function processLine(line: string) {
  const trimmed = line.trim();
  if (!trimmed) { rl.prompt(); return; }
  try {
    if (trimmed.startsWith('/')) {
      await handleCommand(trimmed);
    } else if (trimmed.startsWith('@')) {
      const sp = trimmed.indexOf(' ');
      if (sp === -1) { log(c.red('usage: @user message')); }
      else {
        const peer = trimmed.slice(1, sp).toLowerCase();
        await sendTo(peer, trimmed.slice(sp + 1));
      }
    } else if (currentPeer) {
      await sendTo(currentPeer, trimmed);
    } else {
      log(c.dim('No peer selected. Use /to <user> or @user <message>. /help for help.'));
    }
  } catch (e: any) {
    log(c.red(`error: ${e.message}`));
  }
  rl.prompt();
}

async function main() {
  // Attach the line listener BEFORE async startup so input is never dropped;
  // anything typed during startup is queued and drained once ready.
  rl.on('line', (line) => {
    if (!ready) { pendingLines.push(line); return; }
    void processLine(line);
  });
  rl.on('SIGINT', cleanupAndExit);

  client.init();

  log(c.bold('🔐 End-to-end encrypted chat (X3DH/PQXDH + Double Ratchet via libsignal)'));
  log(c.dim(`server: ${SERVER}`));
  log(c.dim(`data:   ${DATA_DIR}/${USERNAME}.*`));

  // Publish our prekey bundle (registers username + uploads PUBLIC keys only)
  const bundle = await client.buildPublishBundle();
  await api.publishBundle(USERNAME, bundle);
  log(c.dim(`[published prekey bundle: identity + signed + kyber + ${bundle.oneTimePreKeys.length} one-time prekeys]`));

  // Connect realtime socket
  socket = new RealtimeSocket(
    SERVER, USERNAME, handleFrame,
    (status) => {
      if (status === 'connected') log(c.green('● connected'));
      else if (status === 'reconnecting') log(c.yellow('… reconnecting'));
    }
  );
  socket.connect();

  log(c.dim('Type /help for commands. Set a peer with /to <user>, then just type to chat.'));
  setPrompt();
  rl.prompt();

  // Ready: drain anything queued during startup.
  ready = true;
  for (const line of pendingLines.splice(0)) await processLine(line);
}

function cleanupAndExit() {
  log(c.dim('\nbye 👋'));
  socket?.close();
  rl.close();
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });
