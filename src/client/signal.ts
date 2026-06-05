import fs from 'fs';
import crypto from 'crypto';
import {
  IdentityKeyPair, PrivateKey, PublicKey, KEMKeyPair, KEMPublicKey,
  PreKeyRecord, SignedPreKeyRecord, KyberPreKeyRecord, PreKeyBundle,
  ProtocolAddress, SignalMessage, PreKeySignalMessage, CiphertextMessageType,
  processPreKeyBundle, signalEncrypt, signalDecrypt, signalDecryptPreKey,
} from '@signalapp/libsignal-client';
import { openStores, ProtocolStores } from './stores.js';
import type { PublishedBundle, FetchedBundle } from '../shared/types.js';

const b64 = (u: Uint8Array) => Buffer.from(u).toString('base64');
const unb64 = (s: string) => Buffer.from(s, 'base64');

const DEVICE_ID = 1;
const SIGNED_PREKEY_ID = 1;
const KYBER_PREKEY_ID = 1;
const ONE_TIME_PREKEY_BATCH = 20;

interface ClientMeta {
  registrationId: number;
  nextPreKeyId: number;
}

export class SignalClient {
  stores!: ProtocolStores;
  private meta!: ClientMeta;
  private metaPath: string;
  private storePath: string;

  constructor(public username: string, dataDir: string) {
    fs.mkdirSync(dataDir, { recursive: true });
    this.storePath = `${dataDir}/${username}.store.json`;
    this.metaPath = `${dataDir}/${username}.meta.json`;
  }

  /** Create identity on first run, or load it on subsequent runs. */
  init(): void {
    if (fs.existsSync(this.metaPath)) {
      this.meta = JSON.parse(fs.readFileSync(this.metaPath, 'utf8'));
      // identity key pair is already inside the store file
      const idKeyPair = IdentityKeyPair.generate(); // placeholder; FileStore loads real one
      this.stores = openStores(this.storePath, idKeyPair, this.meta.registrationId);
    } else {
      const idKeyPair = IdentityKeyPair.generate();
      const registrationId = crypto.randomInt(1, 16380);
      this.meta = { registrationId, nextPreKeyId: 100 };
      fs.writeFileSync(this.metaPath, JSON.stringify(this.meta, null, 2));
      this.stores = openStores(this.storePath, idKeyPair, registrationId);
    }
  }

  private saveMeta() { fs.writeFileSync(this.metaPath, JSON.stringify(this.meta, null, 2)); }

  identityPublicKey(): PublicKey {
    return this.stores.file.identityKeyPair().publicKey;
  }

  address(name = this.username): ProtocolAddress {
    return ProtocolAddress.new(name, DEVICE_ID);
  }

  /**
   * Build a full prekey bundle to publish: identity key, a signed prekey,
   * a (post-quantum) kyber prekey, and a batch of one-time prekeys.
   * Private halves are saved into our local stores; only public halves are returned.
   */
  async buildPublishBundle(): Promise<PublishedBundle> {
    const idKeyPair = this.stores.file.identityKeyPair();
    const now = Date.now();

    // signed prekey (Curve25519, signed by identity key)
    const signedPair = PrivateKey.generate();
    const signedSig = idKeyPair.privateKey.sign(signedPair.getPublicKey().serialize());
    await this.stores.signed.saveSignedPreKey(
      SIGNED_PREKEY_ID,
      SignedPreKeyRecord.new(SIGNED_PREKEY_ID, now, signedPair.getPublicKey(), signedPair, signedSig)
    );

    // kyber prekey (post-quantum KEM, signed by identity key) — required for PQXDH
    const kyberPair = KEMKeyPair.generate();
    const kyberSig = idKeyPair.privateKey.sign(kyberPair.getPublicKey().serialize());
    await this.stores.kyber.saveKyberPreKey(
      KYBER_PREKEY_ID,
      KyberPreKeyRecord.new(KYBER_PREKEY_ID, now, kyberPair, kyberSig)
    );

    const oneTimePreKeys = await this.generateOneTimePreKeys(ONE_TIME_PREKEY_BATCH);

    return {
      registrationId: this.meta.registrationId,
      deviceId: DEVICE_ID,
      identityKey: b64(idKeyPair.publicKey.serialize()),
      signedPreKey: { id: SIGNED_PREKEY_ID, publicKey: b64(signedPair.getPublicKey().serialize()), signature: b64(signedSig) },
      kyberPreKey: { id: KYBER_PREKEY_ID, publicKey: b64(kyberPair.getPublicKey().serialize()), signature: b64(kyberSig) },
      oneTimePreKeys,
    };
  }

  /** Generate N one-time prekeys, persist private halves, return public halves. */
  async generateOneTimePreKeys(n: number): Promise<Array<{ id: number; publicKey: string }>> {
    const out: Array<{ id: number; publicKey: string }> = [];
    for (let i = 0; i < n; i++) {
      const id = this.meta.nextPreKeyId++;
      const pair = PrivateKey.generate();
      await this.stores.preKeys.savePreKey(id, PreKeyRecord.new(id, pair.getPublicKey(), pair));
      out.push({ id, publicKey: b64(pair.getPublicKey().serialize()) });
    }
    this.saveMeta();
    return out;
  }

  /**
   * Run X3DH/PQXDH against a peer's fetched bundle, establishing a session.
   * After this we can encrypt to them even before they've replied.
   */
  async establishSession(peer: string, fb: FetchedBundle): Promise<void> {
    const bundle = PreKeyBundle.new(
      fb.registrationId,
      fb.deviceId,
      fb.oneTimePreKey ? fb.oneTimePreKey.id : null,
      fb.oneTimePreKey ? PublicKey.deserialize(unb64(fb.oneTimePreKey.publicKey)) : null,
      fb.signedPreKey.id,
      PublicKey.deserialize(unb64(fb.signedPreKey.publicKey)),
      unb64(fb.signedPreKey.signature),
      PublicKey.deserialize(unb64(fb.identityKey)),
      fb.kyberPreKey.id,
      KEMPublicKey.deserialize(unb64(fb.kyberPreKey.publicKey)),
      unb64(fb.kyberPreKey.signature)
    );

    await processPreKeyBundle(
      bundle,
      this.address(peer),
      this.address(),
      this.stores.sessions,
      this.stores.identity
    );
  }

  hasSession(peer: string): Promise<boolean> {
    return this.stores.sessions.getSession(this.address(peer)).then((s) => s !== null);
  }

  /** Encrypt plaintext for a peer (double ratchet). Returns base64 + msg type. */
  async encrypt(peer: string, plaintext: string): Promise<{ ciphertext: string; msgType: number }> {
    const ct = await signalEncrypt(
      Buffer.from(plaintext, 'utf8'),
      this.address(peer),
      this.address(),
      this.stores.sessions,
      this.stores.identity
    );
    return { ciphertext: b64(ct.serialize()), msgType: ct.type() };
  }

  /** Decrypt an incoming ciphertext from a peer. Handles both PreKey + Whisper. */
  async decrypt(peer: string, msgType: number, ciphertextB64: string): Promise<string> {
    const bytes = unb64(ciphertextB64);
    let plaintext: Uint8Array;

    if (msgType === CiphertextMessageType.PreKey) {
      // first message of a session — runs the recipient half of PQXDH
      plaintext = await signalDecryptPreKey(
        PreKeySignalMessage.deserialize(bytes),
        this.address(peer),
        this.address(),
        this.stores.sessions,
        this.stores.identity,
        this.stores.preKeys,
        this.stores.signed,
        this.stores.kyber
      );
    } else {
      plaintext = await signalDecrypt(
        SignalMessage.deserialize(bytes),
        this.address(peer),
        this.address(),
        this.stores.sessions,
        this.stores.identity
      );
    }
    return Buffer.from(plaintext).toString('utf8');
  }

  /**
   * Safety number: a stable fingerprint over both identity public keys.
   * Two users compare this out-of-band (read it aloud / scan) to detect a
   * man-in-the-middle. This mirrors Signal's safety-number concept; the exact
   * digit derivation here is our own (clearly labeled), not Signal's wire format.
   */
  safetyNumber(peerIdentityKeyB64: string): string {
    const mine = this.identityPublicKey().serialize();
    const theirs = unb64(peerIdentityKeyB64);
    const a = Buffer.from(mine), b = Buffer.from(theirs);
    const [x, y] = Buffer.compare(a, b) <= 0 ? [a, b] : [b, a];
    const digest = crypto.createHash('sha512').update(x).update(y).digest();
    // 60 digits, grouped in 5s — like Signal's display format
    let digits = '';
    for (let i = 0; i < 30; i++) {
      digits += (digest.readUInt16BE(i * 2) % 100000).toString().padStart(5, '0');
    }
    return (digits.match(/.{1,5}/g) ?? []).join(' ');
  }
}
