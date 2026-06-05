import WebSocket from 'ws';
import type {
  PublishedBundle, FetchedBundle, ClientFrame, ServerFrame,
} from '../shared/types.js';

export class ServerApi {
  constructor(private baseUrl: string) {}

  private http(): string {
    return this.baseUrl.replace(/\/$/, '');
  }
  private wsUrl(username: string): string {
    const u = new URL(this.http());
    u.protocol = u.protocol === 'https:' ? 'wss:' : 'ws:';
    u.pathname = '/ws';
    u.searchParams.set('username', username);
    return u.toString();
  }

  async publishBundle(username: string, bundle: PublishedBundle): Promise<void> {
    const r = await fetch(`${this.http()}/v1/keys/${encodeURIComponent(username)}`, {
      method: 'PUT',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(bundle),
    });
    if (!r.ok) throw new Error(`publish failed: ${r.status} ${await r.text()}`);
  }

  async topUpOneTimePreKeys(username: string, keys: Array<{ id: number; publicKey: string }>): Promise<void> {
    await fetch(`${this.http()}/v1/keys/${encodeURIComponent(username)}/onetime`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ oneTimePreKeys: keys }),
    });
  }

  async fetchBundle(username: string): Promise<FetchedBundle | null> {
    const r = await fetch(`${this.http()}/v1/keys/${encodeURIComponent(username)}`);
    if (r.status === 404) return null;
    if (!r.ok) throw new Error(`fetch bundle failed: ${r.status}`);
    return (await r.json()) as FetchedBundle;
  }

  async listUsers(): Promise<Array<{ username: string; online: boolean }>> {
    const r = await fetch(`${this.http()}/v1/users`);
    if (!r.ok) return [];
    const data = (await r.json()) as { users: Array<{ username: string; online: boolean }> };
    return data.users;
  }
}

export class RealtimeSocket {
  private ws?: WebSocket;
  private reconnectTimer?: NodeJS.Timeout;
  private closedByUser = false;

  constructor(
    private baseUrl: string,
    private username: string,
    private onFrame: (f: ServerFrame) => void,
    private onStatus: (s: 'connected' | 'disconnected' | 'reconnecting') => void
  ) {}

  private wsUrl(): string {
    const u = new URL(this.baseUrl.replace(/\/$/, ''));
    u.protocol = u.protocol === 'https:' ? 'wss:' : 'ws:';
    u.pathname = '/ws';
    u.searchParams.set('username', this.username);
    return u.toString();
  }

  connect(): void {
    this.ws = new WebSocket(this.wsUrl());

    this.ws.on('open', () => {
      this.onStatus('connected');
      // keepalive ping for hosts that idle-close (Render does)
      const ping = setInterval(() => {
        if (this.ws?.readyState === WebSocket.OPEN) this.send({ type: 'ping' });
        else clearInterval(ping);
      }, 25000);
    });

    this.ws.on('message', (raw) => {
      try { this.onFrame(JSON.parse(raw.toString()) as ServerFrame); } catch { /* ignore */ }
    });

    this.ws.on('close', () => {
      if (this.closedByUser) return;
      this.onStatus('reconnecting');
      this.reconnectTimer = setTimeout(() => this.connect(), 2000);
    });

    this.ws.on('error', () => { /* close handler will reconnect */ });
  }

  send(frame: ClientFrame): void {
    if (this.ws?.readyState === WebSocket.OPEN) this.ws.send(JSON.stringify(frame));
  }

  close(): void {
    this.closedByUser = true;
    if (this.reconnectTimer) clearTimeout(this.reconnectTimer);
    this.ws?.close();
  }
}
