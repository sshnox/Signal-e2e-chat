// Shared wire-protocol types between client and server.
// NOTE: every key field here is a *public* key or *ciphertext*, base64-encoded.
// No private keys and no plaintext ever cross this boundary.

export interface PublishedBundle {
  registrationId: number;
  deviceId: number;
  identityKey: string; // base64 PublicKey
  signedPreKey: {
    id: number;
    publicKey: string; // base64 PublicKey
    signature: string; // base64
  };
  kyberPreKey: {
    id: number;
    publicKey: string; // base64 KEMPublicKey
    signature: string; // base64
  };
  oneTimePreKeys: Array<{
    id: number;
    publicKey: string; // base64 PublicKey
  }>;
}

// What the server returns when someone wants to start a session.
// The server pops exactly one one-time prekey (or null if exhausted).
export interface FetchedBundle {
  registrationId: number;
  deviceId: number;
  identityKey: string;
  signedPreKey: { id: number; publicKey: string; signature: string };
  kyberPreKey: { id: number; publicKey: string; signature: string };
  oneTimePreKey: { id: number; publicKey: string } | null;
}

// Real-time / queued message envelope. `ciphertext` is an opaque
// libsignal CiphertextMessage; the server cannot read it.
export interface Envelope {
  from: string;
  to: string;
  msgType: number; // CiphertextMessageType: 3 = PreKey, 2 = Whisper
  ciphertext: string; // base64
  ts: number;
}

// WebSocket frames
export type ClientFrame =
  | { type: 'send'; to: string; msgType: number; ciphertext: string; ts: number }
  | { type: 'ping' };

export type ServerFrame =
  | { type: 'message'; envelope: Envelope }
  | { type: 'delivered'; to: string; ts: number }
  | { type: 'error'; message: string }
  | { type: 'pong' }
  | { type: 'presence'; user: string; online: boolean };
