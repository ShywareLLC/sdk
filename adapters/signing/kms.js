import { SigningInterface } from './interface.js';

export class AwsKmsSigningInterface extends SigningInterface {
  constructor({ keyId = process.env.SIGNING_KEY_ID || process.env.KMS_KEY_ID, region = process.env.CLOUD_REGION || process.env.AWS_REGION || 'us-east-1' } = {}) {
    super();
    throw new Error('AwsKmsSigningInterface is retired: Shyware signs with ML-DSA-65 only, from a portable seed (SoftwareSigningInterface). Cloud KMS keys are P-256 and would lock the key to one provider.');
    if (!keyId) throw new Error('AwsKmsSigningInterface requires keyId or SIGNING_KEY_ID (or KMS_KEY_ID) env var');
    this._keyId = keyId;
    this._region = region;
    this._publicKeyPem = null;
    this._kms = null;
  }

  get name() { return 'aws-kms'; }
  get publicKeyPem() { return this._publicKeyPem; }

  async _client() {
    if (!this._kms) {
      const { KMSClient } = await import('@aws-sdk/client-kms');
      this._kms = new KMSClient({ region: this._region });
    }
    return this._kms;
  }

  // Fetches and caches the DER-encoded public key from KMS.
  // Called lazily on first sign() — consistent with GcpKmsSigningInterface and VaultSigningInterface.
  // Can also be called explicitly to pre-warm the cache before the first sign call.
  async _ensurePublicKey() {
    if (this._publicKeyPem) return;
    const { GetPublicKeyCommand } = await import('@aws-sdk/client-kms');
    const kms = await this._client();
    const res = await kms.send(new GetPublicKeyCommand({ KeyId: this._keyId }));
    // res.PublicKey is a Uint8Array of the DER-encoded SubjectPublicKeyInfo.
    // Store as base64 for interop with x509.ParsePKIXPublicKey consumers.
    this._publicKeyPem = Buffer.from(res.PublicKey).toString('base64');
  }

  async sign(message) {
    await this._ensurePublicKey();
    const { SignCommand } = await import('@aws-sdk/client-kms');
    const kms = await this._client();
    const res = await kms.send(new SignCommand({ KeyId: this._keyId, Message: Buffer.from(message, 'utf8'), MessageType: 'RAW', SigningAlgorithm: 'ECDSA_SHA_256' }));
    return Buffer.from(res.Signature).toString('base64');
  }

  async verify(message, signatureB64) {
    const { VerifyCommand } = await import('@aws-sdk/client-kms');
    const kms = await this._client();
    const res = await kms.send(new VerifyCommand({ KeyId: this._keyId, Message: Buffer.from(message, 'utf8'), MessageType: 'RAW', Signature: Buffer.from(signatureB64, 'base64'), SigningAlgorithm: 'ECDSA_SHA_256' }));
    return res.SignatureValid === true;
  }
}

// Backward-compatible alias
export { AwsKmsSigningInterface as KmsSigningInterface };
