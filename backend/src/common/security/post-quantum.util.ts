import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  hkdfSync,
  randomBytes,
  sign as cryptoSign,
  verify as cryptoVerify,
} from 'node:crypto';
import { ml_kem768_x25519 } from '@noble/post-quantum/hybrid.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import type { EncryptedFieldEnvelope } from './encrypted-field.util';

export type PostQuantumEncryptedFieldAlgorithm =
  'X25519-ML-KEM-768-AES-256-GCM' | 'ML-KEM-768-AES-256-GCM';

export type PostQuantumSigningAlgorithm = 'ML_DSA_65' | 'ED25519_ML_DSA_65';

export interface PostQuantumEncryptionKeyPair {
  alg: PostQuantumEncryptedFieldAlgorithm;
  kem: 'X25519-ML-KEM-768' | 'ML-KEM-768';
  aead: 'AES-256-GCM';
  nistStandard: string;
  securityLevel: string;
  publicKey: Uint8Array;
  secretKey: Uint8Array;
  publicKeyBase64Url: string;
  publicKeyFingerprint: string;
}

export interface ServerPostQuantumKeySet {
  keyId: string;
  defaultAlgorithm: 'X25519-ML-KEM-768-AES-256-GCM';
  keys: Record<
    PostQuantumEncryptedFieldAlgorithm,
    PostQuantumEncryptionKeyPair
  >;
}

export interface PostQuantumPublicKeyDescriptor {
  alg: PostQuantumEncryptedFieldAlgorithm;
  kem: 'X25519-ML-KEM-768' | 'ML-KEM-768';
  aead: 'AES-256-GCM';
  nistStandard: string;
  securityLevel: string;
  publicKey: string;
  publicKeyFingerprint: string;
}

export interface PostQuantumPublicKeysBundle {
  keyId: string;
  defaultAlgorithm: 'X25519-ML-KEM-768-AES-256-GCM';
  algorithms: PostQuantumPublicKeyDescriptor[];
}

export interface SealPostQuantumFieldOptions {
  alg: PostQuantumEncryptedFieldAlgorithm;
  keyId: string;
  publicKey: string | Uint8Array;
  aad?: string;
}

export interface GeneratedPostQuantumSigningKeyPair {
  algorithm: PostQuantumSigningAlgorithm;
  publicKeyPem: string;
  privateKeyPem: string;
  publicKeyFingerprint: string;
}

const AES_GCM_ALGORITHM = 'aes-256-gcm';
const GCM_IV_BYTES = 12;
const GCM_AUTH_TAG_BYTES = 16;

const ED25519_RAW_PUBLIC_KEY_BYTES = 32;
const ED25519_RAW_PRIVATE_KEY_BYTES = 32;
const ED25519_SIGNATURE_BYTES = 64;

const ML_DSA_65_PUBLIC_KEY_BYTES = ml_dsa65.lengths.publicKey ?? 1952;
const ML_DSA_65_SECRET_KEY_BYTES = ml_dsa65.lengths.secretKey ?? 4032;
const ML_DSA_65_SIGNATURE_BYTES = ml_dsa65.lengths.signature ?? 3309;

const HYBRID_PUBLIC_KEY_BYTES =
  ED25519_RAW_PUBLIC_KEY_BYTES + ML_DSA_65_PUBLIC_KEY_BYTES;
const HYBRID_SECRET_KEY_BYTES =
  ED25519_RAW_PRIVATE_KEY_BYTES + ML_DSA_65_SECRET_KEY_BYTES;
const HYBRID_SIGNATURE_BYTES =
  ED25519_SIGNATURE_BYTES + ML_DSA_65_SIGNATURE_BYTES;

// RFC 8410 ASN.1 DER prefixes for raw 32-byte Ed25519 keys.
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
const ED25519_PKCS8_PREFIX = Buffer.from(
  '302e020100300506032b657004220420',
  'hex',
);

const ML_DSA_65_PUBLIC_PEM_LABEL = 'ML-DSA-65 PUBLIC KEY';
const ML_DSA_65_PRIVATE_PEM_LABEL = 'ML-DSA-65 PRIVATE KEY';
const HYBRID_PUBLIC_PEM_LABEL = 'ED25519-ML-DSA-65 PUBLIC KEY';
const HYBRID_PRIVATE_PEM_LABEL = 'ED25519-ML-DSA-65 PRIVATE KEY';

const ML_DSA_65_CONTEXT = Buffer.from(
  'vervet:attestation:ml-dsa-65:v1',
  'utf8',
);
const HYBRID_ML_DSA_CONTEXT = Buffer.from(
  'vervet:attestation:ed25519-ml-dsa-65:v1',
  'utf8',
);
const HYBRID_ED25519_DOMAIN_PREFIX = Buffer.from(
  'vervet:attestation:ed25519-ml-dsa-65:v1:',
  'utf8',
);

export function isPostQuantumEncryptedFieldAlgorithm(
  alg: string,
): alg is PostQuantumEncryptedFieldAlgorithm {
  return (
    alg === 'X25519-ML-KEM-768-AES-256-GCM' || alg === 'ML-KEM-768-AES-256-GCM'
  );
}

export function isPostQuantumSigningAlgorithm(
  algorithm: string,
): algorithm is PostQuantumSigningAlgorithm {
  return algorithm === 'ML_DSA_65' || algorithm === 'ED25519_ML_DSA_65';
}

export function deriveServerPqcEncryptionKeySet(
  masterSeed: string,
  keyId: string,
): ServerPostQuantumKeySet {
  const trimmedKeyId = keyId.trim();

  if (!trimmedKeyId) {
    throw new Error('PQC encryption keyId must not be empty.');
  }

  const masterIkm = Buffer.from(masterSeed, 'utf8');
  const salt = createHash('sha256')
    .update(`vervet:pqc-kem-salt:v1:${trimmedKeyId}`)
    .digest();

  const hybridSeed = new Uint8Array(
    hkdfSync(
      'sha256',
      masterIkm,
      salt,
      Buffer.from(`vervet:pqc-kem-keygen:v1:X25519-ML-KEM-768:${trimmedKeyId}`),
      ml_kem768_x25519.lengths.seed ?? 32,
    ),
  );
  const hybridPair = ml_kem768_x25519.keygen(hybridSeed);
  const hybridPublicKeyBase64Url = encodeBase64Url(hybridPair.publicKey);

  const mlKemSeed = new Uint8Array(
    hkdfSync(
      'sha256',
      masterIkm,
      salt,
      Buffer.from(`vervet:pqc-kem-keygen:v1:ML-KEM-768:${trimmedKeyId}`),
      ml_kem768.lengths.seed ?? 64,
    ),
  );
  const mlKemPair = ml_kem768.keygen(mlKemSeed);
  const mlKemPublicKeyBase64Url = encodeBase64Url(mlKemPair.publicKey);

  return {
    keyId: trimmedKeyId,
    defaultAlgorithm: 'X25519-ML-KEM-768-AES-256-GCM',
    keys: {
      'X25519-ML-KEM-768-AES-256-GCM': {
        alg: 'X25519-ML-KEM-768-AES-256-GCM',
        kem: 'X25519-ML-KEM-768',
        aead: 'AES-256-GCM',
        nistStandard: 'FIPS 203 + X25519 (X-Wing)',
        securityLevel: 'NIST Level 3 (Hybrid)',
        publicKey: hybridPair.publicKey,
        secretKey: hybridPair.secretKey,
        publicKeyBase64Url: hybridPublicKeyBase64Url,
        publicKeyFingerprint: hashBytesHex(hybridPair.publicKey),
      },
      'ML-KEM-768-AES-256-GCM': {
        alg: 'ML-KEM-768-AES-256-GCM',
        kem: 'ML-KEM-768',
        aead: 'AES-256-GCM',
        nistStandard: 'FIPS 203',
        securityLevel: 'NIST Level 3',
        publicKey: mlKemPair.publicKey,
        secretKey: mlKemPair.secretKey,
        publicKeyBase64Url: mlKemPublicKeyBase64Url,
        publicKeyFingerprint: hashBytesHex(mlKemPair.publicKey),
      },
    },
  };
}

export function serializePublicKeysBundle(
  keySet: ServerPostQuantumKeySet,
): PostQuantumPublicKeysBundle {
  const orderedAlgorithms: PostQuantumEncryptedFieldAlgorithm[] = [
    'X25519-ML-KEM-768-AES-256-GCM',
    'ML-KEM-768-AES-256-GCM',
  ];

  return {
    keyId: keySet.keyId,
    defaultAlgorithm: keySet.defaultAlgorithm,
    algorithms: orderedAlgorithms.map((alg) => {
      const entry = keySet.keys[alg];

      return {
        alg: entry.alg,
        kem: entry.kem,
        aead: entry.aead,
        nistStandard: entry.nistStandard,
        securityLevel: entry.securityLevel,
        publicKey: entry.publicKeyBase64Url,
        publicKeyFingerprint: entry.publicKeyFingerprint,
      };
    }),
  };
}

export function sealPostQuantumEncryptedField(
  plaintext: string,
  options: SealPostQuantumFieldOptions,
): EncryptedFieldEnvelope {
  const publicKeyBytes =
    typeof options.publicKey === 'string'
      ? decodeBase64Flexible(options.publicKey, 'publicKey')
      : new Uint8Array(options.publicKey);
  const kem = getKemForAlgorithm(options.alg);

  if (publicKeyBytes.byteLength !== kem.lengths.publicKey) {
    throw new Error(
      `Invalid ${options.alg} public key length (expected ${kem.lengths.publicKey} bytes).`,
    );
  }

  const { cipherText, sharedSecret } = kem.encapsulate(publicKeyBytes);
  const encapsulatedKey = encodeBase64Url(cipherText);
  const aesKey = derivePqcAeadKey(
    sharedSecret,
    cipherText,
    options.alg,
    options.keyId,
  );
  const iv = randomBytes(GCM_IV_BYTES);
  const cipher = createCipheriv(AES_GCM_ALGORITHM, aesKey, iv);
  cipher.setAAD(
    buildPqcBoundAad(options.alg, options.keyId, encapsulatedKey, options.aad),
  );
  const encrypted = Buffer.concat([
    cipher.update(plaintext, 'utf8'),
    cipher.final(),
  ]);
  const authTag = cipher.getAuthTag();
  const combinedCiphertext = Buffer.concat([encrypted, authTag]);

  return {
    alg: options.alg,
    keyId: options.keyId,
    encapsulatedKey,
    iv: encodeBase64Url(iv),
    ciphertext: encodeBase64Url(combinedCiphertext),
    ...(options.aad !== undefined ? { aad: options.aad } : {}),
  };
}

export function openPostQuantumEncryptedField(
  envelope: EncryptedFieldEnvelope,
  secretKey: Uint8Array,
): string {
  if (!isPostQuantumEncryptedFieldAlgorithm(envelope.alg)) {
    throw new Error('Unsupported post-quantum encrypted field algorithm.');
  }

  if (!envelope.encapsulatedKey) {
    throw new Error(
      `Encrypted field envelope for ${envelope.alg} must include encapsulatedKey.`,
    );
  }

  const kem = getKemForAlgorithm(envelope.alg);
  const encapsulatedKeyBytes = decodeBase64Flexible(
    envelope.encapsulatedKey,
    'encapsulatedKey',
  );

  if (encapsulatedKeyBytes.byteLength !== kem.lengths.cipherText) {
    throw new Error(
      `Invalid ${envelope.alg} encapsulatedKey length (expected ${kem.lengths.cipherText} bytes).`,
    );
  }

  const iv = decodeBase64Flexible(envelope.iv, 'iv');

  if (iv.byteLength !== GCM_IV_BYTES) {
    throw new Error('Encrypted field iv must be 12 bytes.');
  }

  const ciphertextWithMaybeTag = decodeBase64Flexible(
    envelope.ciphertext,
    'ciphertext',
  );

  if (
    !envelope.authTag &&
    ciphertextWithMaybeTag.byteLength <= GCM_AUTH_TAG_BYTES
  ) {
    throw new Error(
      'Encrypted field ciphertext must include encrypted bytes plus auth tag.',
    );
  }

  const authTag = envelope.authTag
    ? decodeBase64Flexible(envelope.authTag, 'authTag')
    : ciphertextWithMaybeTag.subarray(
        ciphertextWithMaybeTag.byteLength - GCM_AUTH_TAG_BYTES,
      );
  const ciphertext = envelope.authTag
    ? ciphertextWithMaybeTag
    : ciphertextWithMaybeTag.subarray(
        0,
        ciphertextWithMaybeTag.byteLength - GCM_AUTH_TAG_BYTES,
      );

  if (authTag.byteLength !== GCM_AUTH_TAG_BYTES) {
    throw new Error('Encrypted field authTag must be 16 bytes.');
  }

  const sharedSecret = kem.decapsulate(encapsulatedKeyBytes, secretKey);
  const aesKey = derivePqcAeadKey(
    sharedSecret,
    encapsulatedKeyBytes,
    envelope.alg,
    envelope.keyId,
  );
  const canonicalEncapsulatedKey = encodeBase64Url(encapsulatedKeyBytes);

  const decipher = createDecipheriv(AES_GCM_ALGORITHM, aesKey, iv);
  decipher.setAAD(
    buildPqcBoundAad(
      envelope.alg,
      envelope.keyId,
      canonicalEncapsulatedKey,
      envelope.aad,
    ),
  );
  decipher.setAuthTag(authTag);

  return Buffer.concat([
    decipher.update(ciphertext),
    decipher.final(),
  ]).toString('utf8');
}

export function generatePostQuantumSigningKeyPair(
  algorithm: PostQuantumSigningAlgorithm,
): GeneratedPostQuantumSigningKeyPair {
  if (algorithm === 'ML_DSA_65') {
    const { publicKey, secretKey } = ml_dsa65.keygen();
    const publicKeyPem = encodePem(ML_DSA_65_PUBLIC_PEM_LABEL, publicKey);
    const privateKeyPem = encodePem(ML_DSA_65_PRIVATE_PEM_LABEL, secretKey);

    return {
      algorithm,
      publicKeyPem,
      privateKeyPem,
      publicKeyFingerprint: hashStringHex(publicKeyPem),
    };
  }

  const edPair = generateKeyPairSync('ed25519');
  const edPublicRaw = extractEd25519RawPublicKey(
    edPair.publicKey.export({ format: 'der', type: 'spki' }),
  );
  const edPrivateRaw = extractEd25519RawPrivateKey(
    edPair.privateKey.export({ format: 'der', type: 'pkcs8' }),
  );
  const mlDsaPair = ml_dsa65.keygen();

  const combinedPublic = Buffer.concat([edPublicRaw, mlDsaPair.publicKey]);
  const combinedPrivate = Buffer.concat([edPrivateRaw, mlDsaPair.secretKey]);

  const publicKeyPem = encodePem(HYBRID_PUBLIC_PEM_LABEL, combinedPublic);
  const privateKeyPem = encodePem(HYBRID_PRIVATE_PEM_LABEL, combinedPrivate);

  return {
    algorithm,
    publicKeyPem,
    privateKeyPem,
    publicKeyFingerprint: hashStringHex(publicKeyPem),
  };
}

export function signPostQuantumAttestation(
  algorithm: PostQuantumSigningAlgorithm,
  privateKeyPem: string,
  payload: string,
): string {
  const payloadBytes = Buffer.from(payload, 'utf8');

  if (algorithm === 'ML_DSA_65') {
    const secretKey = decodePem(privateKeyPem, ML_DSA_65_PRIVATE_PEM_LABEL);

    if (secretKey.byteLength !== ML_DSA_65_SECRET_KEY_BYTES) {
      throw new Error('Invalid ML-DSA-65 private key length.');
    }

    const signature = ml_dsa65.sign(payloadBytes, secretKey, {
      context: ML_DSA_65_CONTEXT,
    });

    return Buffer.from(signature).toString('base64');
  }

  const compositeSecret = decodePem(privateKeyPem, HYBRID_PRIVATE_PEM_LABEL);

  if (compositeSecret.byteLength !== HYBRID_SECRET_KEY_BYTES) {
    throw new Error('Invalid ED25519_ML_DSA_65 private key length.');
  }

  const edPrivateRaw = compositeSecret.subarray(
    0,
    ED25519_RAW_PRIVATE_KEY_BYTES,
  );
  const mlDsaSecretKey = compositeSecret.subarray(
    ED25519_RAW_PRIVATE_KEY_BYTES,
  );

  const edPrivateKey = createPrivateKey({
    key: Buffer.concat([ED25519_PKCS8_PREFIX, edPrivateRaw]),
    format: 'der',
    type: 'pkcs8',
  });
  const edMessage = Buffer.concat([HYBRID_ED25519_DOMAIN_PREFIX, payloadBytes]);
  const edSignature = cryptoSign(null, edMessage, edPrivateKey);
  const mlDsaSignature = ml_dsa65.sign(payloadBytes, mlDsaSecretKey, {
    context: HYBRID_ML_DSA_CONTEXT,
  });

  return Buffer.concat([edSignature, mlDsaSignature]).toString('base64');
}

export function verifyPostQuantumAttestationSignature(
  algorithm: PostQuantumSigningAlgorithm,
  publicKeyPem: string,
  payload: string,
  signature: string,
): boolean {
  try {
    const payloadBytes = Buffer.from(payload, 'utf8');
    const signatureBytes = Buffer.from(signature, 'base64');

    if (algorithm === 'ML_DSA_65') {
      if (signatureBytes.byteLength !== ML_DSA_65_SIGNATURE_BYTES) {
        return false;
      }

      const publicKey = decodePem(publicKeyPem, ML_DSA_65_PUBLIC_PEM_LABEL);

      if (publicKey.byteLength !== ML_DSA_65_PUBLIC_KEY_BYTES) {
        return false;
      }

      return ml_dsa65.verify(signatureBytes, payloadBytes, publicKey, {
        context: ML_DSA_65_CONTEXT,
      });
    }

    if (signatureBytes.byteLength !== HYBRID_SIGNATURE_BYTES) {
      return false;
    }

    const compositePublic = decodePem(publicKeyPem, HYBRID_PUBLIC_PEM_LABEL);

    if (compositePublic.byteLength !== HYBRID_PUBLIC_KEY_BYTES) {
      return false;
    }

    const edPublicRaw = compositePublic.subarray(
      0,
      ED25519_RAW_PUBLIC_KEY_BYTES,
    );
    const mlDsaPublicKey = compositePublic.subarray(
      ED25519_RAW_PUBLIC_KEY_BYTES,
    );

    const edSignature = signatureBytes.subarray(0, ED25519_SIGNATURE_BYTES);
    const mlDsaSignature = signatureBytes.subarray(ED25519_SIGNATURE_BYTES);

    const edPublicKey = createPublicKey({
      key: Buffer.concat([ED25519_SPKI_PREFIX, edPublicRaw]),
      format: 'der',
      type: 'spki',
    });
    const edMessage = Buffer.concat([
      HYBRID_ED25519_DOMAIN_PREFIX,
      payloadBytes,
    ]);

    const edValid = cryptoVerify(null, edMessage, edPublicKey, edSignature);
    const mlDsaValid = ml_dsa65.verify(
      mlDsaSignature,
      payloadBytes,
      mlDsaPublicKey,
      {
        context: HYBRID_ML_DSA_CONTEXT,
      },
    );

    return edValid && mlDsaValid;
  } catch {
    return false;
  }
}

export function assertValidPostQuantumPublicKeyPem(
  algorithm: PostQuantumSigningAlgorithm,
  publicKeyPem: string,
): void {
  if (algorithm === 'ML_DSA_65') {
    const publicKey = decodePem(publicKeyPem, ML_DSA_65_PUBLIC_PEM_LABEL);

    if (publicKey.byteLength !== ML_DSA_65_PUBLIC_KEY_BYTES) {
      throw new Error(
        `Invalid ML-DSA-65 public key length (expected ${ML_DSA_65_PUBLIC_KEY_BYTES} bytes).`,
      );
    }

    return;
  }

  const compositePublic = decodePem(publicKeyPem, HYBRID_PUBLIC_PEM_LABEL);

  if (compositePublic.byteLength !== HYBRID_PUBLIC_KEY_BYTES) {
    throw new Error(
      `Invalid ED25519_ML_DSA_65 public key length (expected ${HYBRID_PUBLIC_KEY_BYTES} bytes).`,
    );
  }

  const edPublicRaw = compositePublic.subarray(0, ED25519_RAW_PUBLIC_KEY_BYTES);
  createPublicKey({
    key: Buffer.concat([ED25519_SPKI_PREFIX, edPublicRaw]),
    format: 'der',
    type: 'spki',
  });
}

function getKemForAlgorithm(alg: PostQuantumEncryptedFieldAlgorithm) {
  return alg === 'X25519-ML-KEM-768-AES-256-GCM' ? ml_kem768_x25519 : ml_kem768;
}

function derivePqcAeadKey(
  sharedSecret: Uint8Array,
  encapsulatedKeyBytes: Uint8Array,
  alg: PostQuantumEncryptedFieldAlgorithm,
  keyId: string,
): Buffer {
  const salt = createHash('sha256').update(encapsulatedKeyBytes).digest();
  const info = Buffer.from(
    `vervet:pqc-encrypted-submission:v1:${alg}:${keyId}`,
    'utf8',
  );

  return Buffer.from(hkdfSync('sha256', sharedSecret, salt, info, 32));
}

function buildPqcBoundAad(
  alg: PostQuantumEncryptedFieldAlgorithm,
  keyId: string,
  canonicalEncapsulatedKey: string,
  callerAad?: string,
): Buffer {
  return Buffer.from(
    `vervet:pqc-aad:v1:${alg}:${keyId}:${canonicalEncapsulatedKey}:${callerAad ?? ''}`,
    'utf8',
  );
}

function extractEd25519RawPublicKey(spkiDer: Buffer): Buffer {
  if (
    spkiDer.byteLength !==
      ED25519_SPKI_PREFIX.byteLength + ED25519_RAW_PUBLIC_KEY_BYTES ||
    !spkiDer
      .subarray(0, ED25519_SPKI_PREFIX.byteLength)
      .equals(ED25519_SPKI_PREFIX)
  ) {
    throw new Error('Unexpected Ed25519 SPKI DER structure.');
  }

  return spkiDer.subarray(ED25519_SPKI_PREFIX.byteLength);
}

function extractEd25519RawPrivateKey(pkcs8Der: Buffer): Buffer {
  if (
    pkcs8Der.byteLength !==
      ED25519_PKCS8_PREFIX.byteLength + ED25519_RAW_PRIVATE_KEY_BYTES ||
    !pkcs8Der
      .subarray(0, ED25519_PKCS8_PREFIX.byteLength)
      .equals(ED25519_PKCS8_PREFIX)
  ) {
    throw new Error('Unexpected Ed25519 PKCS8 DER structure.');
  }

  return pkcs8Der.subarray(ED25519_PKCS8_PREFIX.byteLength);
}

function encodePem(label: string, bytes: Uint8Array): string {
  const base64 = Buffer.from(bytes).toString('base64');
  const lines = base64.match(/.{1,64}/g) ?? [];

  return `-----BEGIN ${label}-----\n${lines.join('\n')}\n-----END ${label}-----\n`;
}

function decodePem(pem: string, expectedLabel: string): Buffer {
  const normalized = pem.trim().replace(/\r\n/g, '\n');
  const beginMarker = `-----BEGIN ${expectedLabel}-----`;
  const endMarker = `-----END ${expectedLabel}-----`;

  if (!normalized.startsWith(beginMarker) || !normalized.endsWith(endMarker)) {
    throw new Error(`Expected PEM block with label '${expectedLabel}'.`);
  }

  const body = normalized
    .slice(beginMarker.length, normalized.length - endMarker.length)
    .replace(/\s+/g, '');

  if (body.length === 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(body)) {
    throw new Error(`Malformed base64 payload in '${expectedLabel}' PEM.`);
  }

  return Buffer.from(body, 'base64');
}

function encodeBase64Url(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('base64url');
}

function decodeBase64Flexible(value: string, fieldName: string): Buffer {
  const trimmed = value.trim();

  if (trimmed.length === 0 || !/^[A-Za-z0-9+/_-]+={0,2}$/.test(trimmed)) {
    throw new Error(`Encrypted field ${fieldName} is not valid base64.`);
  }

  const normalized = trimmed.replace(/-/g, '+').replace(/_/g, '/');

  return Buffer.from(normalized, 'base64');
}

function hashBytesHex(bytes: Uint8Array): string {
  return createHash('sha256').update(bytes).digest('hex');
}

function hashStringHex(value: string): string {
  return createHash('sha256').update(value.trim(), 'utf8').digest('hex');
}
