import { Prisma, PrismaClient } from '@prisma/client';
import { PrismaPg } from '@prisma/adapter-pg';
import { buildBlindIndex } from '../src/common/security/blind-index.util';
import { sealString } from '../src/common/security/sealed-data.util';

const prisma = new PrismaClient({
  adapter: new PrismaPg({
    connectionString: process.env.DATABASE_URL!,
  }),
});
const batchSize = Number(process.env.PRIVACY_BACKFILL_BATCH_SIZE ?? 100);
const minimizePlaintext =
  process.env.PRIVACY_BACKFILL_MINIMIZE_PLAINTEXT === 'true';

const dataEncryptionSecret = readRequiredEnv('DATA_ENCRYPTION_MASTER_SECRET');
const blindIndexSecret = readRequiredEnv('BLIND_INDEX_MASTER_SECRET');

async function main() {
  const [attestations, resolutionRequests, batchRows] = await Promise.all([
    backfillAttestations(),
    backfillResolutionRequests(),
    backfillResolutionBatchRows(),
  ]);

  console.log(
    JSON.stringify(
      {
        minimizePlaintext,
        updated: {
          attestations,
          resolutionRequests,
          batchRows,
        },
      },
      null,
      2,
    ),
  );
}

async function backfillAttestations() {
  let updated = 0;

  while (true) {
    const rows = await prisma.attestation.findMany({
      where: {
        OR: [
          {
            recipientIdentifierSnapshotBlindIndex: null,
            recipientIdentifierSnapshot: { not: '' },
          },
          {
            recipientIdentifierSnapshotCiphertext: null,
            recipientIdentifierSnapshot: { not: '' },
          },
          {
            displayNameSnapshotCiphertext: null,
            displayNameSnapshot: { not: null },
          },
          { addressRawCiphertext: null, addressRaw: { not: null } },
          {
            addressNormalizedBlindIndex: null,
            addressNormalized: { not: null },
          },
          { canonicalPayloadCiphertext: null, canonicalPayload: { not: '' } },
          { payloadCiphertext: null },
        ],
      },
      take: batchSize,
    });

    if (rows.length === 0) {
      return updated;
    }

    for (const row of rows) {
      const data: Prisma.AttestationUpdateInput = {};

      if (row.recipientIdentifierSnapshot) {
        data.recipientIdentifierSnapshotBlindIndex = buildBlindIndex(
          row.recipientIdentifierSnapshot,
          blindIndexSecret,
        );
        data.recipientIdentifierSnapshotCiphertext = seal(
          row.recipientIdentifierSnapshot,
        );
      }

      if (row.displayNameSnapshot) {
        data.displayNameSnapshotCiphertext = seal(row.displayNameSnapshot);
      }

      if (row.addressRaw) {
        data.addressRawCiphertext = seal(row.addressRaw);
      }

      if (row.addressNormalized) {
        data.addressNormalizedBlindIndex = buildBlindIndex(
          row.addressNormalized,
          blindIndexSecret,
        );
      }

      if (row.canonicalPayload) {
        data.canonicalPayloadCiphertext = seal(row.canonicalPayload);
      }

      if (row.payload !== null && row.payload !== undefined) {
        data.payloadCiphertext = sealJson(row.payload);
      }

      if (minimizePlaintext) {
        data.recipientIdentifierSnapshot = '';
        data.displayNameSnapshot = null;
        data.addressRaw = null;
        data.addressNormalized = null;
        data.canonicalPayload = '';
        data.payload = {};
      }

      if (Object.keys(data).length > 0) {
        await prisma.attestation.update({
          where: {
            id: row.id,
          },
          data,
        });
        updated += 1;
      }
    }
  }
}

async function backfillResolutionRequests() {
  let updated = 0;

  while (true) {
    const rows = await prisma.resolutionRequest.findMany({
      where: {
        OR: [
          {
            recipientIdentifierInputCiphertext: null,
            recipientIdentifierInput: { not: '' },
          },
          {
            recipientIdentifierNormalizedBlindIndex: null,
            recipientIdentifierNormalized: { not: '' },
          },
          {
            providedAddressRawCiphertext: null,
            providedAddressRaw: { not: null },
          },
          {
            providedAddressNormalizedBlindIndex: null,
            providedAddressNormalized: { not: null },
          },
          {
            responseDataCiphertext: null,
            responseData: { not: Prisma.DbNull },
          },
          { metadataCiphertext: null, metadata: { not: Prisma.DbNull } },
        ],
      },
      take: batchSize,
    });

    if (rows.length === 0) {
      return updated;
    }

    for (const row of rows) {
      const data: Prisma.ResolutionRequestUpdateInput = {};

      if (row.recipientIdentifierInput) {
        data.recipientIdentifierInputCiphertext = seal(
          row.recipientIdentifierInput,
        );
      }

      if (row.recipientIdentifierNormalized) {
        data.recipientIdentifierNormalizedBlindIndex = buildBlindIndex(
          row.recipientIdentifierNormalized,
          blindIndexSecret,
        );
      }

      if (row.providedAddressRaw) {
        data.providedAddressRawCiphertext = seal(row.providedAddressRaw);
      }

      if (row.providedAddressNormalized) {
        data.providedAddressNormalizedBlindIndex = buildBlindIndex(
          row.providedAddressNormalized,
          blindIndexSecret,
        );
      }

      if (row.responseData !== null && row.responseData !== undefined) {
        data.responseDataCiphertext = sealJson(row.responseData);
      }

      if (row.metadata !== null && row.metadata !== undefined) {
        data.metadataCiphertext = sealJson(row.metadata);
      }

      if (minimizePlaintext) {
        data.recipientIdentifierInput = '';
        data.recipientIdentifierNormalized = '';
        data.providedAddressRaw = null;
        data.providedAddressNormalized = null;
        data.responseData = Prisma.DbNull;
        data.metadata = Prisma.DbNull;
      }

      if (Object.keys(data).length > 0) {
        await prisma.resolutionRequest.update({
          where: {
            id: row.id,
          },
          data,
        });
        updated += 1;
      }
    }
  }
}

async function backfillResolutionBatchRows() {
  let updated = 0;

  while (true) {
    const rows = await prisma.resolutionBatchRow.findMany({
      where: {
        OR: [
          {
            recipientIdentifierInputCiphertext: null,
            recipientIdentifierInput: { not: '' },
          },
          {
            submittedAddressRawCiphertext: null,
            submittedAddressRaw: { not: '' },
          },
          {
            responseDataCiphertext: null,
            responseData: { not: Prisma.DbNull },
          },
        ],
      },
      take: batchSize,
    });

    if (rows.length === 0) {
      return updated;
    }

    for (const row of rows) {
      const data: Prisma.ResolutionBatchRowUpdateInput = {};

      if (row.recipientIdentifierInput) {
        data.recipientIdentifierInputCiphertext = seal(
          row.recipientIdentifierInput,
        );
      }

      if (row.submittedAddressRaw) {
        data.submittedAddressRawCiphertext = seal(row.submittedAddressRaw);
      }

      if (row.responseData !== null && row.responseData !== undefined) {
        data.responseDataCiphertext = sealJson(row.responseData);
      }

      if (minimizePlaintext) {
        data.recipientIdentifierInput = '';
        data.submittedAddressRaw = '';
        data.responseData = Prisma.DbNull;
      }

      if (Object.keys(data).length > 0) {
        await prisma.resolutionBatchRow.update({
          where: {
            id: row.id,
          },
          data,
        });
        updated += 1;
      }
    }
  }
}

function seal(value: string) {
  return sealString(value, dataEncryptionSecret);
}

function sealJson(value: Prisma.JsonValue) {
  return seal(JSON.stringify(value));
}

function readRequiredEnv(name: string) {
  const value = process.env[name]?.trim();

  if (!value) {
    throw new Error(`${name} is required.`);
  }

  return value;
}

void main()
  .catch((error) => {
    console.error(error);
    process.exitCode = 1;
  })
  .finally(async () => {
    await prisma.$disconnect();
  });
