import {
  assertValidPostQuantumPublicKeyPem,
  deriveServerPqcEncryptionKeySet,
  generatePostQuantumSigningKeyPair,
  openPostQuantumEncryptedField,
  sealPostQuantumEncryptedField,
  serializePublicKeysBundle,
  signPostQuantumAttestation,
  verifyPostQuantumAttestationSignature,
} from './post-quantum.util';

describe('post-quantum cryptography utilities', () => {
  describe('FIPS 203 ML-KEM encrypted submission', () => {
    it('derives deterministic server key sets per keyId and exposes public key bundle', () => {
      const first = deriveServerPqcEncryptionKeySet(
        'test-pqc-master-seed',
        'vervet-pqc-kem-v1',
      );
      const second = deriveServerPqcEncryptionKeySet(
        'test-pqc-master-seed',
        'vervet-pqc-kem-v1',
      );
      const rotated = deriveServerPqcEncryptionKeySet(
        'test-pqc-master-seed',
        'vervet-pqc-kem-v2',
      );

      expect(
        first.keys['X25519-ML-KEM-768-AES-256-GCM'].publicKeyBase64Url,
      ).toBe(second.keys['X25519-ML-KEM-768-AES-256-GCM'].publicKeyBase64Url);
      expect(first.keys['ML-KEM-768-AES-256-GCM'].publicKeyBase64Url).toBe(
        second.keys['ML-KEM-768-AES-256-GCM'].publicKeyBase64Url,
      );
      expect(
        rotated.keys['X25519-ML-KEM-768-AES-256-GCM'].publicKeyBase64Url,
      ).not.toBe(
        first.keys['X25519-ML-KEM-768-AES-256-GCM'].publicKeyBase64Url,
      );

      const bundle = serializePublicKeysBundle(first);
      expect(bundle.keyId).toBe('vervet-pqc-kem-v1');
      expect(bundle.defaultAlgorithm).toBe('X25519-ML-KEM-768-AES-256-GCM');
      expect(bundle.algorithms).toHaveLength(2);
      expect(bundle.algorithms.map((item) => item.alg)).toEqual([
        'X25519-ML-KEM-768-AES-256-GCM',
        'ML-KEM-768-AES-256-GCM',
      ]);
      expect(bundle.algorithms[0].publicKeyFingerprint).toHaveLength(64);
    });

    it.each([
      'X25519-ML-KEM-768-AES-256-GCM' as const,
      'ML-KEM-768-AES-256-GCM' as const,
    ])('seals and opens %s envelopes with bound AAD', (alg) => {
      const keySet = deriveServerPqcEncryptionKeySet(
        'vervet-pqc-seed-roundtrip',
        'vervet-pqc-kem-v1',
      );
      const keyPair = keySet.keys[alg];
      const envelope = sealPostQuantumEncryptedField('alice@partner.example', {
        alg,
        keyId: keySet.keyId,
        publicKey: keyPair.publicKeyBase64Url,
        aad: 'recipientIdentifier',
      });

      expect(envelope.alg).toBe(alg);
      expect(envelope.encapsulatedKey).toBeDefined();
      expect(openPostQuantumEncryptedField(envelope, keyPair.secretKey)).toBe(
        'alice@partner.example',
      );
    });

    it('rejects tampered ciphertext, encapsulatedKey, AAD, keyId, or wrong secret key', () => {
      const keySet = deriveServerPqcEncryptionKeySet(
        'vervet-pqc-seed-tamper',
        'vervet-pqc-kem-v1',
      );
      const otherKeySet = deriveServerPqcEncryptionKeySet(
        'different-pqc-seed',
        'vervet-pqc-kem-v1',
      );
      const keyPair = keySet.keys['X25519-ML-KEM-768-AES-256-GCM'];
      const envelope = sealPostQuantumEncryptedField(
        '0x8ba1f109551bd432803012645ac136ddd64dba72',
        {
          alg: 'X25519-ML-KEM-768-AES-256-GCM',
          keyId: keySet.keyId,
          publicKey: keyPair.publicKeyBase64Url,
          aad: 'destinationAddress',
        },
      );

      expect(() =>
        openPostQuantumEncryptedField(
          envelope,
          otherKeySet.keys['X25519-ML-KEM-768-AES-256-GCM'].secretKey,
        ),
      ).toThrow();

      expect(() =>
        openPostQuantumEncryptedField(
          {
            ...envelope,
            aad: 'tampered-aad',
          },
          keyPair.secretKey,
        ),
      ).toThrow();

      expect(() =>
        openPostQuantumEncryptedField(
          {
            ...envelope,
            keyId: 'vervet-pqc-kem-v2',
          },
          keyPair.secretKey,
        ),
      ).toThrow();

      const tamperedCipher = Buffer.from(envelope.ciphertext, 'base64url');
      tamperedCipher[0] ^= 0xff;
      expect(() =>
        openPostQuantumEncryptedField(
          {
            ...envelope,
            ciphertext: tamperedCipher.toString('base64url'),
          },
          keyPair.secretKey,
        ),
      ).toThrow();

      const tamperedKem = Buffer.from(
        envelope.encapsulatedKey ?? '',
        'base64url',
      );
      tamperedKem[0] ^= 0xff;
      expect(() =>
        openPostQuantumEncryptedField(
          {
            ...envelope,
            encapsulatedKey: tamperedKem.toString('base64url'),
          },
          keyPair.secretKey,
        ),
      ).toThrow();
    });
  });

  describe('FIPS 204 ML-DSA-65 and hybrid Ed25519+ML-DSA-65 attestation signatures', () => {
    it.each(['ML_DSA_65' as const, 'ED25519_ML_DSA_65' as const])(
      'generates valid PEMs and signs/verifies payloads for %s',
      (algorithm) => {
        const keyPair = generatePostQuantumSigningKeyPair(algorithm);
        const payload = JSON.stringify({
          partnerSlug: 'acme-pay',
          algorithm,
          recipientIdentifier: 'merchant@acme',
        });

        expect(() =>
          assertValidPostQuantumPublicKeyPem(algorithm, keyPair.publicKeyPem),
        ).not.toThrow();

        const signature = signPostQuantumAttestation(
          algorithm,
          keyPair.privateKeyPem,
          payload,
        );

        expect(
          verifyPostQuantumAttestationSignature(
            algorithm,
            keyPair.publicKeyPem,
            payload,
            signature,
          ),
        ).toBe(true);
        expect(
          verifyPostQuantumAttestationSignature(
            algorithm,
            keyPair.publicKeyPem,
            `${payload} `,
            signature,
          ),
        ).toBe(false);
      },
    );

    it('requires both Ed25519 and ML-DSA-65 halves to verify in hybrid mode', () => {
      const keyPair = generatePostQuantumSigningKeyPair('ED25519_ML_DSA_65');
      const payload = '{"canonical":"hybrid-attestation"}';
      const signature = signPostQuantumAttestation(
        'ED25519_ML_DSA_65',
        keyPair.privateKeyPem,
        payload,
      );

      const corruptedEd25519Half = Buffer.from(signature, 'base64');
      corruptedEd25519Half[0] ^= 0x01;
      expect(
        verifyPostQuantumAttestationSignature(
          'ED25519_ML_DSA_65',
          keyPair.publicKeyPem,
          payload,
          corruptedEd25519Half.toString('base64'),
        ),
      ).toBe(false);

      const corruptedMlDsaHalf = Buffer.from(signature, 'base64');
      corruptedMlDsaHalf[100] ^= 0x01;
      expect(
        verifyPostQuantumAttestationSignature(
          'ED25519_ML_DSA_65',
          keyPair.publicKeyPem,
          payload,
          corruptedMlDsaHalf.toString('base64'),
        ),
      ).toBe(false);
    });

    it('rejects cross-algorithm PEM mismatches', () => {
      const mlDsaPair = generatePostQuantumSigningKeyPair('ML_DSA_65');
      const hybridPair = generatePostQuantumSigningKeyPair('ED25519_ML_DSA_65');

      expect(() =>
        assertValidPostQuantumPublicKeyPem(
          'ED25519_ML_DSA_65',
          mlDsaPair.publicKeyPem,
        ),
      ).toThrow();
      expect(() =>
        assertValidPostQuantumPublicKeyPem(
          'ML_DSA_65',
          hybridPair.publicKeyPem,
        ),
      ).toThrow();
    });
  });
});
