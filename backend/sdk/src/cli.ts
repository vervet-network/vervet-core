#!/usr/bin/env node
import { readFile, writeFile } from 'node:fs/promises';
import {
  VervetClient,
  createSignedAttestation,
  type CreateAttestationBatchRequest,
  type CreateAttestationRequest,
  type UnsignedAttestationRequest,
} from './index.js';

type JsonRecord = Record<string, unknown>;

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

  if (command === 'submit') {
    const input = await readJsonFile(readRequiredFlag(flags, 'input'));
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
      : await client.submitAttestation(
          input as unknown as CreateAttestationRequest,
        );

    await writeOutput(result, flags.output);
    return;
  }

  if (command === 'sign-submit') {
    const signedPayload = await signInput(flags);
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
      : await client.submitAttestation(
          signedPayload as CreateAttestationRequest,
        );

    await writeOutput(result, flags.output);
    return;
  }

  throw new Error(`Unknown command '${command}'.`);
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

async function readJsonFile(path: string): Promise<JsonRecord> {
  return JSON.parse(await readTextFile(path)) as JsonRecord;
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
  vervet-attestation sign --input unsigned.json --private-key key.pem --output signed.json
  vervet-attestation submit --input signed.json --api-key <secret> --base-url <url>
  vervet-attestation sign-submit --input unsigned.json --private-key key.pem --api-key <secret>

Environment fallbacks:
  VERVET_API_KEY
  VERVET_API_URL
  VERVET_ATTESTATION_PRIVATE_KEY_PEM
`);
}

main().catch((error: unknown) => {
  const message = error instanceof Error ? error.message : String(error);
  process.stderr.write(`${message}\n`);
  process.exit(1);
});
