// poc.mjs — verify X3DH/PQXDH + double ratchet round-trip with real libsignal
import * as Signal from '@signalapp/libsignal-client';

const {
  IdentityKeyPair, PrivateKey, PreKeyRecord, SignedPreKeyRecord, KyberPreKeyRecord,
  KEMKeyPair, PreKeyBundle, ProtocolAddress, SessionRecord,
  SessionStore, IdentityKeyStore, PreKeyStore, SignedPreKeyStore, KyberPreKeyStore,
  IdentityChange, Direction, CiphertextMessageType,
  processPreKeyBundle, signalEncrypt, signalDecrypt, signalDecryptPreKey,
  SignalMessage, PreKeySignalMessage,
} = Signal;

const addrKey = a => `${a.name()}.${a.deviceId()}`;

class MemSession extends SessionStore {
  m = new Map();
  async saveSession(a, r) { this.m.set(addrKey(a), r.serialize()); }
  async getSession(a) { const b = this.m.get(addrKey(a)); return b ? SessionRecord.deserialize(b) : null; }
  async getExistingSessions(addrs) { return addrs.map(a => { const b = this.m.get(addrKey(a)); if (!b) throw new Error('no session'); return SessionRecord.deserialize(b); }); }
}
class MemIdentity extends IdentityKeyStore {
  constructor(idKeyPair, regId) { super(); this.idKeyPair = idKeyPair; this.regId = regId; this.known = new Map(); }
  async getIdentityKey() { return this.idKeyPair.privateKey; }
  async getLocalRegistrationId() { return this.regId; }
  async saveIdentity(a, key) {
    const k = addrKey(a); const prev = this.known.get(k);
    this.known.set(k, key.serialize());
    return prev && !Buffer.from(prev).equals(Buffer.from(key.serialize()))
      ? IdentityChange.ReplacedExisting : IdentityChange.NewOrUnchanged;
  }
  async isTrustedIdentity(a, key, _dir) {
    const prev = this.known.get(addrKey(a));
    if (!prev) return true; // trust on first use
    return Buffer.from(prev).equals(Buffer.from(key.serialize()));
  }
  async getIdentity(a) { const b = this.known.get(addrKey(a)); return b ? Signal.PublicKey.deserialize(b) : null; }
}
class MemPreKey extends PreKeyStore {
  m = new Map();
  async savePreKey(id, r) { this.m.set(id, r.serialize()); }
  async getPreKey(id) { const b = this.m.get(id); if (!b) throw new Error('no prekey ' + id); return PreKeyRecord.deserialize(b); }
  async removePreKey(id) { this.m.delete(id); }
}
class MemSigned extends SignedPreKeyStore {
  m = new Map();
  async saveSignedPreKey(id, r) { this.m.set(id, r.serialize()); }
  async getSignedPreKey(id) { const b = this.m.get(id); if (!b) throw new Error('no signed ' + id); return SignedPreKeyRecord.deserialize(b); }
}
class MemKyber extends KyberPreKeyStore {
  m = new Map(); used = new Set();
  async saveKyberPreKey(id, r) { this.m.set(id, r.serialize()); }
  async getKyberPreKey(id) { const b = this.m.get(id); if (!b) throw new Error('no kyber ' + id); return KyberPreKeyRecord.deserialize(b); }
  async markKyberPreKeyUsed(id) { this.used.add(id); }
}

function makeIdentity() {
  const idKeyPair = IdentityKeyPair.generate();
  const regId = Math.floor(Math.random() * 16380) + 1;
  return {
    idKeyPair, regId,
    sessions: new MemSession(),
    identity: new MemIdentity(idKeyPair, regId),
    prekeys: new MemPreKey(),
    signed: new MemSigned(),
    kyber: new MemKyber(),
  };
}

// Build a publishable bundle for a party (server would store the public parts)
async function publishBundle(p, { preKeyId, signedId, kyberId }) {
  const now = Date.now();

  const preKeyPair = PrivateKey.generate();
  await p.prekeys.savePreKey(preKeyId, PreKeyRecord.new(preKeyId, preKeyPair.getPublicKey(), preKeyPair));

  const signedPair = PrivateKey.generate();
  const signedSig = p.idKeyPair.privateKey.sign(signedPair.getPublicKey().serialize());
  await p.signed.saveSignedPreKey(signedId, SignedPreKeyRecord.new(signedId, now, signedPair.getPublicKey(), signedPair, signedSig));

  const kyberPair = KEMKeyPair.generate();
  const kyberSig = p.idKeyPair.privateKey.sign(kyberPair.getPublicKey().serialize());
  await p.kyber.saveKyberPreKey(kyberId, KyberPreKeyRecord.new(kyberId, now, kyberPair, kyberSig));

  return {
    registrationId: p.regId,
    identityKey: p.idKeyPair.publicKey,
    preKeyId, preKeyPub: preKeyPair.getPublicKey(),
    signedId, signedPub: signedPair.getPublicKey(), signedSig,
    kyberId, kyberPub: kyberPair.getPublicKey(), kyberSig,
  };
}

function bundleToPreKeyBundle(b, deviceId = 1) {
  return PreKeyBundle.new(
    b.registrationId, deviceId,
    b.preKeyId, b.preKeyPub,
    b.signedId, b.signedPub, b.signedSig,
    b.identityKey,
    b.kyberId, b.kyberPub, b.kyberSig
  );
}

async function main() {
  const alice = makeIdentity();
  const bob = makeIdentity();
  const aliceAddr = ProtocolAddress.new('alice', 1);
  const bobAddr = ProtocolAddress.new('bob', 1);

  // Bob publishes his prekey bundle to the server
  const bobBundle = await publishBundle(bob, { preKeyId: 31337, signedId: 22, kyberId: 99 });

  // Alice fetches Bob's bundle and runs X3DH/PQXDH
  await processPreKeyBundle(
    bundleToPreKeyBundle(bobBundle), bobAddr, aliceAddr,
    alice.sessions, alice.identity
  );

  // Alice's first message → PreKey type (carries the handshake)
  const ct1 = await signalEncrypt(
    Buffer.from('hello bob — first message', 'utf8'),
    bobAddr, aliceAddr, alice.sessions, alice.identity
  );
  console.log('msg1 type =', ct1.type(), '(3=PreKey expected)');

  // Bob receives & decrypts the PreKey message
  const pt1 = await signalDecryptPreKey(
    PreKeySignalMessage.deserialize(ct1.serialize()),
    aliceAddr, bobAddr,
    bob.sessions, bob.identity, bob.prekeys, bob.signed, bob.kyber
  );
  console.log('bob decrypted:', Buffer.from(pt1).toString('utf8'));

  // Bob replies → Whisper type (ratchet established)
  const ct2 = await signalEncrypt(
    Buffer.from('hey alice — got it', 'utf8'),
    aliceAddr, bobAddr, bob.sessions, bob.identity
  );
  console.log('msg2 type =', ct2.type(), '(2=Whisper expected)');

  const pt2 = await signalDecrypt(
    SignalMessage.deserialize(ct2.serialize()),
    bobAddr, aliceAddr, alice.sessions, alice.identity
  );
  console.log('alice decrypted:', Buffer.from(pt2).toString('utf8'));

  // Several more round-trips to exercise the ratchet (forward secrecy: keys rotate)
  for (let i = 0; i < 3; i++) {
    const a = await signalEncrypt(Buffer.from(`a->b #${i}`, 'utf8'), bobAddr, aliceAddr, alice.sessions, alice.identity);
    const ap = await signalDecrypt(SignalMessage.deserialize(a.serialize()), aliceAddr, bobAddr, bob.sessions, bob.identity);
    const b = await signalEncrypt(Buffer.from(`b->a #${i}`, 'utf8'), aliceAddr, bobAddr, bob.sessions, bob.identity);
    const bp = await signalDecrypt(SignalMessage.deserialize(b.serialize()), bobAddr, aliceAddr, alice.sessions, alice.identity);
    console.log(`round ${i}:`, Buffer.from(ap).toString(), '|', Buffer.from(bp).toString());
  }

  console.log('\n✅ PoC OK: PQXDH handshake + double ratchet round-trips succeeded.');
}

main().catch(e => { console.error('❌ PoC FAILED:', e); process.exit(1); });
