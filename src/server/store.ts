import type { PublishedBundle, FetchedBundle, Envelope } from '../shared/types.js';

/**
 * In-memory directory + message store.
 *
 * This holds ONLY public key material and opaque ciphertext. There is no
 * libsignal import in the entire server — by construction it cannot derive
 * any session key or read any message body.
 *
 * For a real deployment you'd back this with Postgres/Redis (Render offers
 * managed Postgres). It's intentionally simple here; on a free Render
 * instance the process may sleep and lose state, which is fine for a demo:
 * clients re-publish keys on startup and undelivered messages are best-effort.
 */
export class Store {
  private bundles = new Map<string, PublishedBundle>();
  private queues = new Map<string, Envelope[]>(); // offline message queue per user

  hasUser(username: string): boolean {
    return this.bundles.has(username);
  }

  listUsers(): string[] {
    return [...this.bundles.keys()];
  }

  publishBundle(username: string, bundle: PublishedBundle): void {
    this.bundles.set(username, bundle);
  }

  /**
   * Return a bundle suitable for X3DH/PQXDH, consuming one one-time prekey.
   * The signed prekey and kyber prekey are reusable; the one-time prekey is
   * popped so each new session gets a fresh one (until the stack is empty).
   */
  takeBundle(username: string): FetchedBundle | null {
    const b = this.bundles.get(username);
    if (!b) return null;

    const otp = b.oneTimePreKeys.shift() ?? null;

    return {
      registrationId: b.registrationId,
      deviceId: b.deviceId,
      identityKey: b.identityKey,
      signedPreKey: b.signedPreKey,
      kyberPreKey: b.kyberPreKey,
      oneTimePreKey: otp,
    };
  }

  /** How many one-time prekeys remain (clients top up when low). */
  preKeyCount(username: string): number {
    return this.bundles.get(username)?.oneTimePreKeys.length ?? 0;
  }

  /** Add freshly generated one-time prekeys to an existing bundle. */
  addOneTimePreKeys(username: string, keys: Array<{ id: number; publicKey: string }>): void {
    const b = this.bundles.get(username);
    if (b) b.oneTimePreKeys.push(...keys);
  }

  enqueue(env: Envelope): void {
    const q = this.queues.get(env.to) ?? [];
    q.push(env);
    this.queues.set(env.to, q);
  }

  drain(username: string): Envelope[] {
    const q = this.queues.get(username) ?? [];
    this.queues.set(username, []);
    return q;
  }
}
