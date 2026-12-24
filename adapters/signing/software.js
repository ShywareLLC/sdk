import { createPrivateKey, createPublicKey, randomBytes, sign, verify } from 'crypto';
import { SigningInterface } from './interface.js';

// ML-DSA-65 (FIPS 204, pure), the one signature scheme every Shyware ledger
// verifies (core protocol/pqsig). Node 24+. The key is portable: pass its
// 32-byte seed (hex, as core's seed files hold it) or a PKCS#8 PEM; with
// neither, a fresh key whose seed is `seedHex`.
const PKCS8_SEED_PREFIX = Buffer.from('3034020100300b060960864801650304031204228020', 'hex');

function fromSeed(seed) {
  return createPrivateKey({ key: Buffer.concat([PKCS8_SEED_PREFIX, seed]), format: 'der', type: 'pkcs8' });
}

export class SoftwareSigningInterface extends SigningInterface {
  constructor(key = process.env.SIGNING_KEY_SEED_HEX || null) {
    super();
    if (typeof key === 'string' && /^[0-9a-f]{64}$/.test(key.trim())) {
      this._privateKey = fromSeed(Buffer.from(key.trim(), 'hex'));
    } else if (key) {
      this._privateKey = createPrivateKey(key);
    } else {
      const seed = randomBytes(32);
      this._privateKey = fromSeed(seed);
      this.seedHex = seed.toString('hex');
    }
    if (this._privateKey.asymmetricKeyType !== 'ml-dsa-65') throw new Error('SoftwareSigningInterface needs an ML-DSA-65 key');
    this._publicKey = createPublicKey(this._privateKey);
    this._publicKeyPem = this._publicKey.export({ type: 'spki', format: 'pem' });
    this.publicKeyHex = Buffer.from(this._publicKey.export({ format: 'jwk' }).pub, 'base64url').toString('hex');
  }

  get name() { return 'software-ml-dsa-65'; }
  get publicKeyPem() { return this._publicKeyPem; }

  async sign(message) {
    return sign(null, Buffer.from(message, 'utf8'), this._privateKey).toString('base64');
  }

  async verify(message, signatureB64) {
    return verify(null, Buffer.from(message, 'utf8'), this._publicKey, Buffer.from(signatureB64, 'base64'));
  }
}

