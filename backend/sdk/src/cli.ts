#!/usr/bin/env node
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import {
  VervetClient,
  createAttestationSubmissionDryRun,
  createSignedAttestation,
  generateSigningKeyPair,
  type CreateAttestationBatchRequest,
  type CreateAttestationRequest,
  type SupportedSigningKeyAlgorithm,
  type UnsignedAttestationRequest,
  validateAttestationBatchRequest,
  validateAttestationRequest,
} from './index.js';

async function main() {
  const [command, ...args] = process.argv.slice(2);
  const flags = parseFlags(args);

  if (!command || flags.help) {
    printUsage();
    return;
  }

  if (command === 'sign') {
    const signedPayload = await signInput(flags);
    await writeOutput(signedPayload, flags.output);
    return;
  }

  if (command === 'generate-key') {
    const generatedKey = await generateKey(flags);
    await writeOutput(generatedKey, flags.output);
    return;
  }

  if (command === 'generate-sandbox-key') {
    const sandboxBundle = await generateSandboxKeyBundle(flags);
    await writeOutput(sandboxBundle, flags.output);
    return;
  }

  if (command === 'validate') {
    const validation = await validateInput(flags, {
      requireSignature: Boolean(flags.requireSignature),
    });
    await writeOutput(validation, flags.output);

    if (!validation.valid) {
      process.exitCode = 1;
    }

    return;
  }

  if (command === 'submit') {
    const input = await readJsonFile(readRequiredFlag(flags, 'input'));

    if (flags.dryRun) {
      const dryRun = await buildDryRun(input, flags);
      await writeOutput(dryRun, flags.output);
      process.exitCode = dryRun.validation.valid ? 0 : 1;
      return;
    }

    const client = new VervetClient({
      apiKey:
        readOptionalFlag(flags, 'apiKey') ?? process.env.VERVET_API_KEY ?? '',
      baseUrl:
        readOptionalFlag(flags, 'baseUrl') ??
        process.env.VERVET_API_URL ??
        'http://localhost:3000',
    });
    const result = isBatchInput(input)
      ? await client.submitAttestationBatch(input)
      : await client.submitAttestation(input as CreateAttestationRequest);

    await writeOutput(result, flags.output);
    return;
  }

  if (command === 'sign-submit') {
    const signedPayload = await signInput(flags);

    if (flags.dryRun) {
      const dryRun = await buildDryRun(signedPayload, flags);
      await writeOutput(dryRun, flags.output);
      process.exitCode = dryRun.validation.valid ? 0 : 1;
      return;
    }

    const client = new VervetClient({
      apiKey:
        readOptionalFlag(flags, 'apiKey') ?? process.env.VERVET_API_KEY ?? '',
      baseUrl:
        readOptionalFlag(flags, 'baseUrl') ??
        process.env.VERVET_API_URL ??
        'http://localhost:3000',
    });
    const result = isBatchInput(signedPayload)
      ? await client.submitAttestationBatch(signedPayload)
      : await client.submitAttestation(signedPayload);

    await writeOutput(result, flags.output);
    return;
  }

  throw new Error(`Unknown command '${command}'.`);
}

async function generateKey(flags: Record<string, string | boolean>) {
  const algorithm = parseSigningAlgorithmFlag(
    readOptionalFlag(flags, 'algorithm'),
    'ED25519',
  );
  const generatedKey = generateSigningKeyPair({
    algorithm,
    keyId: readOptionalFlag(flags, 'keyId'),
  });
  const privateKeyOut = readOptionalFlag(flags, 'privateKeyOut');
  const publicKeyOut = readOptionalFlag(flags, 'publicKeyOut');

  if (privateKeyOut) {
    await writeFile(privateKeyOut, generatedKey.privateKeyPem, {
      encoding: 'utf8',
      mode: 0o600,
    });
  }

  if (publicKeyOut) {
    await writeFile(publicKeyOut, generatedKey.publicKeyPem, 'utf8');
  }

  return {
    algorithm: generatedKey.algorithm,
    createdAt: generatedKey.createdAt,
    keyId: generatedKey.keyId,
    privateKeyPath: privateKeyOut ?? null,
    privateKeyPem: privateKeyOut ? undefined : generatedKey.privateKeyPem,
    publicKeyFingerprint: generatedKey.publicKeyFingerprint,
    publicKeyPath: publicKeyOut ?? null,
    publicKeyPem: publicKeyOut ? undefined : generatedKey.publicKeyPem,
  };
}

async function generateSandboxKeyBundle(
  flags: Record<string, string | boolean>,
) {
  const partnerSlug = readRequiredFlag(flags, 'partnerSlug');
  const algorithm = parseSigningAlgorithmFlag(
    readOptionalFlag(flags, 'algorithm'),
    'ED25519',
  );
  const keyId =
    readOptionalFlag(flags, 'keyId') ?? createSandboxKeyId(algorithm);
  const outputDir =
    readOptionalFlag(flags, 'outputDir') ?? './vervet-sandbox-attestation';
  const generatedKey = generateSigningKeyPair({
    algorithm,
    keyId,
  });
  const privateKeyPath = join(outputDir, `${keyId}.private.pem`);
  const publicKeyPath = join(outputDir, `${keyId}.public.pem`);
  const registerPayloadPath = join(outputDir, 'register-signing-key.json');
  const unsignedAttestationPath = join(outputDir, 'unsigned-attestation.json');
  const signedAttestationPath = join(outputDir, 'signed-attestation.json');
  const importPayloadPath = join(outputDir, 'import-attestations.json');
  const readmePath = join(outputDir, 'README.md');
  const issuedAt = new Date().toISOString();
  const unsignedAttestation = buildSandboxUnsignedAttestation({
    algorithm: generatedKey.algorithm,
    issuedAt,
    keyId,
    partnerSlug,
  });
  const signedAttestation = createSignedAttestation(unsignedAttestation, {
    algorithm: generatedKey.algorithm,
    privateKeyPem: generatedKey.privateKeyPem,
  });
  const registerPayload = {
    keyId,
    algorithm: generatedKey.algorithm,
    publicKeyPem: generatedKey.publicKeyPem,
    validFrom: issuedAt,
  };
  const importPayload = {
    attestations: [signedAttestation],
  };

  await mkdir(outputDir, {
    recursive: true,
  });
  await writeFile(privateKeyPath, generatedKey.privateKeyPem, {
    encoding: 'utf8',
    mode: 0o600,
  });
  await writeFile(publicKeyPath, generatedKey.publicKeyPem, 'utf8');
  await writeFile(
    registerPayloadPath,
    `${JSON.stringify(registerPayload, null, 2)}\n`,
    'utf8',
  );
  await writeFile(
    unsignedAttestationPath,
    `${JSON.stringify(unsignedAttestation, null, 2)}\n`,
    'utf8',
  );
  await writeFile(
    signedAttestationPath,
    `${JSON.stringify(signedAttestation, null, 2)}\n`,
    'utf8',
  );
  await writeFile(
    importPayloadPath,
    `${JSON.stringify(importPayload, null, 2)}\n`,
    'utf8',
  );
  await writeFile(
    readmePath,
    buildSandboxBundleReadme({
      importPayloadPath,
      keyId,
      partnerSlug,
      privateKeyPath,
      publicKeyPath,
      registerPayloadPath,
      signedAttestationPath,
      unsignedAttestationPath,
    }),
    'utf8',
  );

  return {
    algorithm: generatedKey.algorithm,
    createdAt: generatedKey.createdAt,
    importPayloadPath,
    keyId,
    partnerSlug,
    privateKeyPath,
    publicKeyFingerprint: generatedKey.publicKeyFingerprint,
    publicKeyPath,
    readmePath,
    registerPayloadPath,
    signedAttestationPath,
    unsignedAttestationPath,
  };
}

async function signInput(flags: Record<string, string | boolean>) {
  const input = await readJsonFile(readRequiredFlag(flags, 'input'));
  const privateKeyPath = readOptionalFlag(flags, 'privateKey');
  const privateKeyPem =
    readOptionalFlag(flags, 'privateKeyPem') ??
    (privateKeyPath ? await readTextFile(privateKeyPath) : null) ??
    process.env.VERVET_ATTESTATION_PRIVATE_KEY_PEM;

  if (!privateKeyPem || typeof privateKeyPem !== 'string') {
    throw new Error(
      'A private key is required. Pass --private-key, --private-key-pem, or VERVET_ATTESTATION_PRIVATE_KEY_PEM.',
    );
  }

  if (isBatchInput(input)) {
    return {
      attestations: input.attestations.map((attestation) =>
        createSignedAttestation(attestation as UnsignedAttestationRequest, {
          privateKeyPem,
        }),
      ),
    } satisfies CreateAttestationBatchRequest;
  }

  return createSignedAttestation(input as UnsignedAttestationRequest, {
    privateKeyPem,
  });
}

function buildSandboxUnsignedAttestation(params: {
  algorithm: SupportedSigningKeyAlgorithm;
  issuedAt: string;
  keyId: string;
  partnerSlug: string;
}): UnsignedAttestationRequest {
  return {
    partnerSlug: params.partnerSlug,
    keyId: params.keyId,
    algorithm: params.algorithm,
    attestationType: 'DESTINATION_ASSIGNMENT',
    sequenceNumber: 1001,
    recipientExternalId: 'sandbox-merchant-001',
    recipientDisplayName: 'Sandbox Merchant',
    recipientIdentifier: `sandbox-merchant@${params.partnerSlug}`,
    identifierKind: 'PARTNER_HANDLE',
    chain: 'base',
    assetCode: 'usdc',
    assetSymbol: 'USDC',
    tokenStandard: 'ERC20',
    contractAddress: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913',
    decimals: 6,
    address: '0x1111111111111111111111111111111111111111',
    memo: '',
    issuedAt: params.issuedAt,
    effectiveFrom: params.issuedAt,
    expiresAt: new Date(Date.now() + 30 * 24 * 60 * 60 * 1000).toISOString(),
  };
}

function buildSandboxBundleReadme(input: {
  importPayloadPath: string;
  keyId: string;
  partnerSlug: string;
  privateKeyPath: string;
  publicKeyPath: string;
  registerPayloadPath: string;
  signedAttestationPath: string;
  unsignedAttestationPath: string;
}) {
  return `# Vervet Sandbox Attestation Bundle

Partner: ${input.partnerSlug}
Key id: ${input.keyId}

Register the public key in Vervet using:

${input.registerPayloadPath}

The private key is local-only:

${input.privateKeyPath}

Sign again after editing the unsigned sample:

\`\`\`bash
vervet-attestation sign \\
  --input ${input.unsignedAttestationPath} \\
  --private-key ${input.privateKeyPath} \\
  --output ${input.signedAttestationPath}
\`\`\`

Validate locally:

\`\`\`bash
vervet-attestation validate \\
  --input ${input.signedAttestationPath} \\
  --public-key ${input.publicKeyPath} \\
  --require-signature
\`\`\`

Paste this file into the Vervet dashboard attestation import page:

${input.importPayloadPath}
`;
}

function createSandboxKeyId(algorithm: SupportedSigningKeyAlgorithm): string {
  const timestamp = new Date()
    .toISOString()
    .slice(0, 19)
    .replace('T', '-')
    .replaceAll('-', '')
    .replaceAll(':', '');
  const slug = algorithm.toLowerCase().replaceAll('_', '-');

  return `sandbox-${slug}-${timestamp}`;
}

function parseSigningAlgorithmFlag(
  value: string | undefined,
  defaultAlgorithm: SupportedSigningKeyAlgorithm,
): SupportedSigningKeyAlgorithm {
  if (!value) {
    return defaultAlgorithm;
  }

  const normalized = value.trim().toUpperCase().replaceAll('-', '_');

  if (
    normalized === 'ED25519' ||
    normalized === 'ML_DSA_65' ||
    normalized === 'ED25519_ML_DSA_65'
  ) {
    return normalized;
  }

  throw new Error(
    `Unsupported --algorithm '${value}'. Supported values: ED25519, ML_DSA_65, ED25519_ML_DSA_65.`,
  );
}

async function validateInput(
  flags: Record<string, string | boolean>,
  options: { requireSignature: boolean },
) {
  const input = await readJsonFile(readRequiredFlag(flags, 'input'));
  const publicKeyPem = await readPublicKey(flags);
  const validationOptions = {
    publicKeyPem,
    requireSignature: options.requireSignature,
  };

  return isBatchInput(input)
    ? validateAttestationBatchRequest(input, validationOptions)
    : validateAttestationRequest(input, validationOptions);
}

async function buildDryRun(
  input: unknown,
  flags: Record<string, string | boolean>,
) {
  const publicKeyPem = await readPublicKey(flags);

  return createAttestationSubmissionDryRun(
    input as CreateAttestationBatchRequest | CreateAttestationRequest,
    {
      baseUrl:
        readOptionalFlag(flags, 'baseUrl') ??
        process.env.VERVET_API_URL ??
        'http://localhost:3000',
      publicKeyPem,
    },
  );
}

async function readPublicKey(flags: Record<string, string | boolean>) {
  const publicKeyPath = readOptionalFlag(flags, 'publicKey');

  return (
    readOptionalFlag(flags, 'publicKeyPem') ??
    (publicKeyPath ? await readTextFile(publicKeyPath) : undefined) ??
    process.env.VERVET_ATTESTATION_PUBLIC_KEY_PEM
  );
}

function parseFlags(args: string[]) {
  const flags: Record<string, string | boolean> = {};

  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index];

    if (!arg?.startsWith('--')) {
      continue;
    }

    const [rawName, inlineValue] = arg.slice(2).split('=', 2);
    const name = toCamelCase(rawName);
    const nextArg = args[index + 1];

    if (inlineValue !== undefined) {
      flags[name] = inlineValue;
      continue;
    }

    if (nextArg && !nextArg.startsWith('--')) {
      flags[name] = nextArg;
      index += 1;
      continue;
    }

    flags[name] = true;
  }

  return flags;
}

function readRequiredFlag(
  flags: Record<string, string | boolean>,
  name: string,
): string {
  const value = flags[name];

  if (!value || typeof value !== 'string') {
    throw new Error(`Missing required --${toKebabCase(name)} flag.`);
  }

  return value;
}

function readOptionalFlag(
  flags: Record<string, string | boolean>,
  name: string,
): string | undefined {
  const value = flags[name];

  return typeof value === 'string' ? value : undefined;
}

async function readJsonFile(path: string): Promise<unknown> {
  return JSON.parse(await readTextFile(path)) as unknown;
}

async function readTextFile(path: string): Promise<string> {
  return readFile(path, 'utf8');
}

async function writeOutput(
  value: unknown,
  outputPath: string | boolean | undefined,
) {
  const serialized = `${JSON.stringify(value, null, 2)}\n`;

  if (typeof outputPath === 'string') {
    await writeFile(outputPath, serialized, 'utf8');
    return;
  }

  process.stdout.write(serialized);
}

function isBatchInput(value: unknown): value is CreateAttestationBatchRequest {
  return (
    typeof value === 'object' &&
    value !== null &&
    'attestations' in value &&
    Array.isArray((value as { attestations: unknown }).attestations)
  );
}

function toCamelCase(value: string): string {
  return value.replace(/-([a-z])/gu, (_, letter: string) =>
    letter.toUpperCase(),
  );
}

function toKebabCase(value: string): string {
  return value.replace(/[A-Z]/gu, (letter) => `-${letter.toLowerCase()}`);
}

function printUsage() {
  process.stdout.write(`Vervet attestation CLI

Usage:
  vervet-attestation generate-key --algorithm ED25519_ML_DSA_65 --key-id primary --private-key-out key.pem --public-key-out key.pub.pem
  vervet-attestation generate-sandbox-key --algorithm ED25519_ML_DSA_65 --partner-slug acme-pay --output-dir ./vervet-sandbox
  vervet-attestation sign --input unsigned.json --private-key key.pem --output signed.json
  vervet-attestation validate --input signed.json --public-key key.pub.pem --require-signature
  vervet-attestation submit --input signed.json --api-key <secret> --base-url <url>
  vervet-attestation submit --input signed.json --dry-run --public-key key.pub.pem
  vervet-attestation sign-submit --input unsigned.json --private-key key.pem --api-key <secret>
  vervet-attestation sign-submit --input unsigned.json --private-key key.pem --dry-run

Environment fallbacks:
  VERVET_API_KEY
  VERVET_API_URL
  VERVET_ATTESTATION_PRIVATE_KEY_PEM
  VERVET_ATTESTATION_PUBLIC_KEY_PEM
`);
}

main().catch((error: unknown) => {
  const message = error instanceof Error ? error.message : String(error);
  process.stderr.write(`${message}\n`);
  process.exit(1);
});
