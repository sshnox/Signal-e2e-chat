import fs from 'fs';
import {
  SessionStore, IdentityKeyStore, PreKeyStore, SignedPreKeyStore, KyberPreKeyStore,
  SessionRecord, PreKeyRecord, SignedPreKeyRecord, KyberPreKeyRecord,
  IdentityKeyPair, PrivateKey, PublicKey, ProtocolAddress, IdentityChange, Direction,
} from '@signalapp/libsignal-client';

const addrKey = (a: ProtocolAddress) => `${a.name()}.${a.deviceId()}`;

/**
 * All five libsignal stores backed by a single JSON file on disk.
 *
 * Everything persisted here is THIS client's own secret state: its identity
 * private key, prekey private keys, and ratchet session state. It never leaves
 * the device. Records are serialized with libsignal's own .serialize() so the
 * exact ratchet state survives restarts.
 */
interface Persisted {
  identityKeyPair: string; // base64
  registrationId: number;
  identities: Record<string, string>; // addr -> base64 PublicKey (peers we've seen)
  sessions: Record<string, string>;   // addr -> base64 SessionRecord
  preKeys: Record<number, string>;     // id  -> base64 PreKeyRecord
  signedPreKeys: Record<number, string>;
  kyberPreKeys: Record<number, string>;
}

// Owns the shared persisted blob; the five libsignal stores below all read
// and write through a single FileStore instance.
export class FileStore {
  private data: Persisted;
  constructor(private filePath: string, idKeyPair: IdentityKeyPair, regId: number) {
    if (fs.existsSync(filePath)) {
      this.data = JSON.parse(fs.readFileSync(filePath, 'utf8'));
    } else {
      this.data = {
        identityKeyPair: Buffer.from(idKeyPair.serialize()).toString('base64'),
        registrationId: regId,
        identities: {}, sessions: {}, preKeys: {}, signedPreKeys: {}, kyberPreKeys: {},
      };
      this.flush();
    }
  }
  raw() { return this.data; }
  flush() { fs.writeFileSync(this.filePath, JSON.stringify(this.data, null, 2)); }

  identityKeyPair(): IdentityKeyPair {
    return IdentityKeyPair.deserialize(Buffer.from(this.data.identityKeyPair, 'base64'));
  }
  registrationId(): number { return this.data.registrationId; }
}

const b64 = (u: Uint8Array) => Buffer.from(u).toString('base64');
const unb64 = (s: string) => Buffer.from(s, 'base64');

export class Identity extends IdentityKeyStore {
  constructor(private s: FileStore) { super(); }
  async getIdentityKey(): Promise<PrivateKey> { return this.s.identityKeyPair().privateKey; }
  async getLocalRegistrationId(): Promise<number> { return this.s.registrationId(); }
  async saveIdentity(name: ProtocolAddress, key: PublicKey): Promise<IdentityChange> {
    const k = addrKey(name);
    const prev = this.s.raw().identities[k];
    this.s.raw().identities[k] = b64(key.serialize());
    this.s.flush();
    return prev && prev !== b64(key.serialize())
      ? IdentityChange.ReplacedExisting : IdentityChange.NewOrUnchanged;
  }
  async isTrustedIdentity(name: ProtocolAddress, key: PublicKey, _d: Direction): Promise<boolean> {
    const prev = this.s.raw().identities[addrKey(name)];
    if (!prev) return true;                 // trust on first use
    return prev === b64(key.serialize());    // afterwards, must match (detects MITM / key change)
  }
  async getIdentity(name: ProtocolAddress): Promise<PublicKey | null> {
    const v = this.s.raw().identities[addrKey(name)];
    return v ? PublicKey.deserialize(unb64(v)) : null;
  }
}

export class Sessions extends SessionStore {
  constructor(private s: FileStore) { super(); }
  async saveSession(name: ProtocolAddress, record: SessionRecord): Promise<void> {
    this.s.raw().sessions[addrKey(name)] = b64(record.serialize());
    this.s.flush();
  }
  async getSession(name: ProtocolAddress): Promise<SessionRecord | null> {
    const v = this.s.raw().sessions[addrKey(name)];
    return v ? SessionRecord.deserialize(unb64(v)) : null;
  }
  async getExistingSessions(addresses: ProtocolAddress[]): Promise<SessionRecord[]> {
    return addresses.map((a) => {
      const v = this.s.raw().sessions[addrKey(a)];
      if (!v) throw new Error(`no session for ${addrKey(a)}`);
      return SessionRecord.deserialize(unb64(v));
    });
  }
}

export class PreKeys extends PreKeyStore {
  constructor(private s: FileStore) { super(); }
  async savePreKey(id: number, record: PreKeyRecord): Promise<void> {
    this.s.raw().preKeys[id] = b64(record.serialize()); this.s.flush();
  }
  async getPreKey(id: number): Promise<PreKeyRecord> {
    const v = this.s.raw().preKeys[id];
    if (!v) throw new Error(`no prekey ${id}`);
    return PreKeyRecord.deserialize(unb64(v));
  }
  async removePreKey(id: number): Promise<void> {
    delete this.s.raw().preKeys[id]; this.s.flush(); // one-time prekey consumed → PFS
  }
}

export class SignedPreKeys extends SignedPreKeyStore {
  constructor(private s: FileStore) { super(); }
  async saveSignedPreKey(id: number, record: SignedPreKeyRecord): Promise<void> {
    this.s.raw().signedPreKeys[id] = b64(record.serialize()); this.s.flush();
  }
  async getSignedPreKey(id: number): Promise<SignedPreKeyRecord> {
    const v = this.s.raw().signedPreKeys[id];
    if (!v) throw new Error(`no signed prekey ${id}`);
    return SignedPreKeyRecord.deserialize(unb64(v));
  }
}

export class KyberPreKeys extends KyberPreKeyStore {
  constructor(private s: FileStore) { super(); }
  async saveKyberPreKey(id: number, record: KyberPreKeyRecord): Promise<void> {
    this.s.raw().kyberPreKeys[id] = b64(record.serialize()); this.s.flush();
  }
  async getKyberPreKey(id: number): Promise<KyberPreKeyRecord> {
    const v = this.s.raw().kyberPreKeys[id];
    if (!v) throw new Error(`no kyber prekey ${id}`);
    return KyberPreKeyRecord.deserialize(unb64(v));
  }
  async markKyberPreKeyUsed(_id: number): Promise<void> {
    // Last-resort kyber prekey is reusable in this demo; nothing to delete.
  }
}

export interface ProtocolStores {
  file: FileStore;
  identity: Identity;
  sessions: Sessions;
  preKeys: PreKeys;
  signed: SignedPreKeys;
  kyber: KyberPreKeys;
}

export function openStores(filePath: string, idKeyPair: IdentityKeyPair, regId: number): ProtocolStores {
  const file = new FileStore(filePath, idKeyPair, regId);
  return {
    file,
    identity: new Identity(file),
    sessions: new Sessions(file),
    preKeys: new PreKeys(file),
    signed: new SignedPreKeys(file),
    kyber: new KyberPreKeys(file),
  };
}
