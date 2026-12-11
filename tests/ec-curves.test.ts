import * as crypto from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { PasskeyAuthenticator } from '../src/index';
import { encodeCOSEPublicKey } from '../src/cose';
import {
  generateKeyPair,
  signData,
  selectAlgorithm,
  extractPublicKeyFromPrivate,
  detectAlgorithmFromKey,
  readPKCS8PrivateKey,
  writePKCS8PrivateKey
} from '../src/helpers';

const CURVES = [
  { name: 'ES256', alg: -7, pubLen: 65, coordLen: 32, namedCurve: 'prime256v1', hash: 'sha256', crv: 1 },
  { name: 'ES384', alg: -35, pubLen: 97, coordLen: 48, namedCurve: 'secp384r1', hash: 'sha384', crv: 2 },
  { name: 'ES512', alg: -36, pubLen: 133, coordLen: 66, namedCurve: 'secp521r1', hash: 'sha512', crv: 3 }
];

const RP_ID = 'example.com';
const USER_ID = Buffer.from('user123').toString('base64url');

function creationOptions(alg: number): any {
  return {
    challenge: Buffer.from('challenge').toString('base64url'),
    rp: { name: 'Example', id: RP_ID },
    user: { id: USER_ID, name: 'user', displayName: 'User' },
    pubKeyCredParams: [{ type: 'public-key', alg }]
  };
}

function contains(haystack: Uint8Array, needle: Uint8Array): boolean {
  return Buffer.from(haystack).indexOf(Buffer.from(needle)) !== -1;
}

describe.each(CURVES)('$name (alg $alg)', ({ alg, pubLen, coordLen, namedCurve, hash, crv }) => {
  test('generateKeyPair produces uncompressed point of correct size on correct curve', () => {
    const { privateKey, publicKeyBytes } = generateKeyPair(alg);
    expect(publicKeyBytes.length).toBe(pubLen);
    expect(publicKeyBytes[0]).toBe(0x04);
    expect(privateKey.asymmetricKeyDetails?.namedCurve).toBe(namedCurve);
  });

  test('signData signature verifies with the matching hash', () => {
    const { privateKey } = generateKeyPair(alg);
    const data = Buffer.from('authData||clientDataHash');
    const sig = signData(data, privateKey, alg);
    const ok = crypto.verify(hash, data, crypto.createPublicKey(privateKey), sig);
    expect(ok).toBe(true);
  });

  test('signData signature does not verify with a different hash', () => {
    const { privateKey } = generateKeyPair(alg);
    const data = Buffer.from('authData||clientDataHash');
    const sig = signData(data, privateKey, alg);
    const wrongHash = hash === 'sha256' ? 'sha512' : 'sha256';
    expect(crypto.verify(wrongHash, data, crypto.createPublicKey(privateKey), sig)).toBe(false);
  });

  test('encodeCOSEPublicKey embeds x and y coordinates', () => {
    const { publicKeyBytes } = generateKeyPair(alg);
    const cose = encodeCOSEPublicKey(publicKeyBytes, alg);
    expect(contains(cose, publicKeyBytes.slice(1, 1 + coordLen))).toBe(true);
    expect(contains(cose, publicKeyBytes.slice(1 + coordLen))).toBe(true);
    expect(cose.length).toBeGreaterThan(2 * coordLen);
  });

  test('encodeCOSEPublicKey encodes integer-keyed map with algorithm and curve', () => {
    const { publicKeyBytes } = generateKeyPair(alg);
    const cose = encodeCOSEPublicKey(publicKeyBytes, alg);
    // Negative CBOR int -N encodes as 0x20|(N-1) for N<=24, else 0x38 (N-1)
    const algBytes = alg === -7 ? [0x26] : [0x38, -1 - alg];
    const header = [
      0xa5,             // map(5)
      0x01, 0x02,       // 1 (kty): 2 (EC2)
      0x03, ...algBytes, // 3 (alg): alg
      0x20, crv         // -1 (crv): crv
    ];
    expect(Buffer.from(cose).subarray(0, header.length)).toEqual(Buffer.from(header));
    // -2 (x) and -3 (y) keys follow the coordinates
    expect(contains(cose, new Uint8Array([0x21, 0x58, coordLen]))).toBe(true);
    expect(contains(cose, new Uint8Array([0x22, 0x58, coordLen]))).toBe(true);
  });

  test('encodeCOSEPublicKey rejects wrong length', () => {
    expect(() => encodeCOSEPublicKey(new Uint8Array(pubLen - 1).fill(4), alg)).toThrow();
  });

  test('encodeCOSEPublicKey rejects missing 0x04 prefix', () => {
    const { publicKeyBytes } = generateKeyPair(alg);
    const bad = new Uint8Array(publicKeyBytes);
    bad[0] = 0x02;
    expect(() => encodeCOSEPublicKey(bad, alg)).toThrow();
  });

  test('selectAlgorithm accepts algorithm', () => {
    expect(selectAlgorithm([{ type: 'public-key', alg }])).toBe(alg);
  });

  test('extractPublicKeyFromPrivate returns matching raw point', () => {
    const { privateKey, publicKeyBytes } = generateKeyPair(alg);
    expect(Buffer.from(extractPublicKeyFromPrivate(privateKey, alg))).toEqual(Buffer.from(publicKeyBytes));
  });

  test('detectAlgorithmFromKey maps curve to algorithm', () => {
    const { privateKey } = generateKeyPair(alg);
    expect(detectAlgorithmFromKey(privateKey)).toBe(alg);
  });

  test('PKCS8 write/read round trip preserves algorithm and public key', () => {
    const { privateKey, publicKeyBytes } = generateKeyPair(alg);
    const file = path.join(os.tmpdir(), `passkey-test-${process.pid}-${alg}.pem`);
    try {
      writePKCS8PrivateKey(privateKey, file);
      const loaded = readPKCS8PrivateKey(file)!;
      expect(detectAlgorithmFromKey(loaded)).toBe(alg);
      expect(Buffer.from(extractPublicKeyFromPrivate(loaded, alg))).toEqual(Buffer.from(publicKeyBytes));
    } finally {
      fs.rmSync(file, { force: true });
    }
  });

  test('credentialCreate then credentialGet yields verifiable assertion', async () => {
    const authenticator = new PasskeyAuthenticator();
    const reg = await authenticator.credentialCreate(creationOptions(alg));
    const stored = authenticator.getCredential(reg.id)!;
    expect(stored.algorithm).toBe(alg);
    expect(stored.publicKey.length).toBe(pubLen);

    const assertion = await authenticator.credentialGet({
      challenge: Buffer.from('c2').toString('base64url'),
      rpId: RP_ID,
      allowCredentials: [{ id: reg.id, type: 'public-key' }]
    } as any);

    const authData = Buffer.from(assertion.response.authenticatorData, 'base64url');
    const clientData = Buffer.from(assertion.response.clientDataJSON, 'base64url');
    const signed = Buffer.concat([authData, crypto.createHash('sha256').update(clientData).digest()]);
    const sig = Buffer.from(assertion.response.signature, 'base64url');
    const ok = crypto.verify(hash, signed, crypto.createPublicKey(stored.privateKey), sig);
    expect(ok).toBe(true);
  });

  test('credentialCreate with PKCS8 key file uses that key', async () => {
    const { privateKey, publicKeyBytes } = generateKeyPair(alg);
    const file = path.join(os.tmpdir(), `passkey-test-create-${process.pid}-${alg}.pem`);
    try {
      writePKCS8PrivateKey(privateKey, file);
      const authenticator = new PasskeyAuthenticator();
      const reg = await authenticator.credentialCreate(creationOptions(alg), file);
      const stored = authenticator.getCredential(reg.id)!;
      expect(stored.algorithm).toBe(alg);
      expect(Buffer.from(stored.publicKey)).toEqual(Buffer.from(publicKeyBytes));
    } finally {
      fs.rmSync(file, { force: true });
    }
  });
});

describe('unsupported EC curves', () => {
  test('selectAlgorithm rejects when no supported algorithm is offered', () => {
    expect(() => selectAlgorithm([{ type: 'public-key', alg: -999 }])).toThrow(/ES384, ES512/);
  });

  test('credentialCreate rejects PKCS8 key whose algorithm is not offered by RP', async () => {
    const { privateKey } = generateKeyPair(-35);
    const file = path.join(os.tmpdir(), `passkey-test-mismatch-${process.pid}.pem`);
    try {
      writePKCS8PrivateKey(privateKey, file);
      const authenticator = new PasskeyAuthenticator();
      await expect(authenticator.credentialCreate(creationOptions(-7), file)).rejects.toThrow(/not supported by RP/);
    } finally {
      fs.rmSync(file, { force: true });
    }
  });

  test('detectAlgorithmFromKey rejects secp256k1', () => {
    const { privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'secp256k1' });
    expect(() => detectAlgorithmFromKey(privateKey)).toThrow(/P-256, P-384, and P-521/);
  });

  test('selectAlgorithm prefers first supported entry in server order', () => {
    expect(
      selectAlgorithm([
        { type: 'public-key', alg: -999 },
        { type: 'public-key', alg: -35 },
        { type: 'public-key', alg: -7 }
      ])
    ).toBe(-35);
  });
});
