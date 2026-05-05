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
  const [recipients, recipientIdentifiers, recipientDestinations] =
    await Promise.all([
      backfillRecipients(),
      backfillRecipientIdentifiers(),
      backfillRecipientDestinations(),
    ]);
  const [webhookDeliveries, auditLogs] = await Promise.all([
    backfillWebhookDeliveries(),
    backfillAuditLogs(),
  ]);

  console.log(
    JSON.stringify(
      {
        minimizePlaintext,
        updated: {
          attestations,
          resolutionRequests,
          batchRows,
          recipients,
          recipientIdentifiers,
          recipientDestinations,
          webhookDeliveries,
          auditLogs,
        },
      },
      null,
      2,
    ),
  );
}

async function backfillAuditLogs() {
  if (!minimizePlaintext) {
    return backfillAuditLogMetadataCiphertext();
  }

  let updated = 0;
  let cursor: string | undefined;

  while (true) {
    const rows = await prisma.auditLog.findMany({
      ...(cursor
        ? {
            cursor: {
              id: cursor,
            },
            skip: 1,
          }
        : {}),
      orderBy: {
        id: 'asc',
      },
      take: batchSize,
    });

    if (rows.length === 0) {
      return updated;
    }

    for (const row of rows) {
      const data: Prisma.AuditLogUpdateInput = {};

      if (row.metadata !== null && row.metadata !== undefined) {
        if (!row.metadataCiphertext) {
          data.metadataCiphertext = sealJson(row.metadata);
        }

        if (!isEmptyJsonObject(row.metadata)) {
          data.metadata = {};
        }
      }

      if (Object.keys(data).length > 0) {
        await prisma.auditLog.update({
          where: {
            id: row.id,
          },
          data,
        });
        updated += 1;
      }
    }

    cursor = rows.at(-1)?.id;
  }
}

async function backfillAuditLogMetadataCiphertext() {
  let updated = 0;

  while (true) {
    const rows = await prisma.auditLog.findMany({
      where: {
        metadataCiphertext: null,
        metadata: { not: Prisma.DbNull },
      },
      take: batchSize,
    });

    if (rows.length === 0) {
      return updated;
    }

    for (const row of rows) {
      if (row.metadata === null || row.metadata === undefined) {
        continue;
      }

      await prisma.auditLog.update({
        where: {
          id: row.id,
        },
        data: {
          metadataCiphertext: sealJson(row.metadata),
        },
      });
      updated += 1;
    }
  }
}

async function backfillWebhookDeliveries() {
  if (!minimizePlaintext) {
    return backfillWebhookDeliveryCiphertext();
  }

  let updated = 0;
  let cursor: string | undefined;

  while (true) {
    const rows = await prisma.webhookDelivery.findMany({
      ...(cursor
        ? {
            cursor: {
              id: cursor,
            },
            skip: 1,
          }
        : {}),
      orderBy: {
        id: 'asc',
      },
      take: batchSize,
    });

    if (rows.length === 0) {
      return updated;
    }

    for (const row of rows) {
      const data: Prisma.WebhookDeliveryUpdateInput = {};

      if (!row.payloadCiphertext) {
        data.payloadCiphertext = sealJson(row.payload);
      }

      if (!isEmptyJsonObject(row.payload)) {
        data.payload = {};
      }

      if (Object.keys(data).length > 0) {
        await prisma.webhookDelivery.update({
          where: {
            id: row.id,
          },
          data,
        });
        updated += 1;
      }
    }

    cursor = rows.at(-1)?.id;
  }
}

async function backfillWebhookDeliveryCiphertext() {
  let updated = 0;

  while (true) {
    const rows = await prisma.webhookDelivery.findMany({
      where: {
        payloadCiphertext: null,
      },
      take: batchSize,
    });

    if (rows.length === 0) {
      return updated;
    }

    for (const row of rows) {
      await prisma.webhookDelivery.update({
        where: {
          id: row.id,
        },
        data: {
          payloadCiphertext: sealJson(row.payload),
        },
      });
      updated += 1;
    }
  }
}

async function backfillRecipients() {
  let updated = 0;

  while (true) {
    const rows = await prisma.recipient.findMany({
      where: {
        OR: [
          {
            displayNameCiphertext: null,
            displayName: { not: null },
          },
          ...(minimizePlaintext ? [{ displayName: { not: null } }] : []),
        ],
      },
      take: batchSize,
    });

    if (rows.length === 0) {
      return updated;
    }

    for (const row of rows) {
      const data: Prisma.RecipientUpdateInput = {};

      if (row.displayName) {
        data.displayNameCiphertext = seal(row.displayName);
      }

      if (minimizePlaintext) {
        data.displayName = null;
      }

      if (Object.keys(data).length > 0) {
        await prisma.recipient.update({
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

async function backfillRecipientIdentifiers() {
  let updated = 0;

  while (true) {
    const rows = await prisma.recipientIdentifier.findMany({
      where: {
        OR: [
          { rawValueCiphertext: null, rawValue: { not: null } },
          {
            normalizedValueBlindIndex: null,
            normalizedValue: { not: null },
          },
          ...(minimizePlaintext
            ? [
                { rawValue: { not: null } },
                { normalizedValue: { not: null } },
              ]
            : []),
        ],
      },
      take: batchSize,
    });

    if (rows.length === 0) {
      return updated;
    }

    for (const row of rows) {
      const data: Prisma.RecipientIdentifierUpdateInput = {};

      if (row.rawValue) {
        data.rawValueCiphertext = seal(row.rawValue);
      }

      if (row.normalizedValue) {
        data.normalizedValueBlindIndex = buildBlindIndex(
          row.normalizedValue,
          blindIndexSecret,
        );
      }

      if (minimizePlaintext) {
        data.rawValue = null;
        data.normalizedValue = null;
      }

      if (Object.keys(data).length > 0) {
        await prisma.recipientIdentifier.update({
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

async function backfillRecipientDestinations() {
  let updated = 0;

  while (true) {
    const rows = await prisma.recipientDestination.findMany({
      where: {
        OR: [
          { addressRawCiphertext: null, addressRaw: { not: null } },
          {
            addressNormalizedBlindIndex: null,
            addressNormalized: { not: null },
          },
          ...(minimizePlaintext
            ? [
                { addressRaw: { not: null } },
                { addressNormalized: { not: null } },
              ]
            : []),
        ],
      },
      take: batchSize,
    });

    if (rows.length === 0) {
      return updated;
    }

    for (const row of rows) {
      const data: Prisma.RecipientDestinationUpdateInput = {};

      if (row.addressRaw) {
        data.addressRawCiphertext = seal(row.addressRaw);
      }

      if (row.addressNormalized) {
        data.addressNormalizedBlindIndex = buildBlindIndex(
          row.addressNormalized,
          blindIndexSecret,
        );
      }

      if (minimizePlaintext) {
        data.addressRaw = null;
        data.addressNormalized = null;
      }

      if (Object.keys(data).length > 0) {
        await prisma.recipientDestination.update({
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
          ...(minimizePlaintext
            ? [
                { recipientIdentifierSnapshot: { not: '' } },
                { displayNameSnapshot: { not: null } },
                { addressRaw: { not: null } },
                { addressNormalized: { not: null } },
                { canonicalPayload: { not: '' } },
              ]
            : []),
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
          ...(minimizePlaintext
            ? [
                { recipientIdentifierInput: { not: '' } },
                { recipientIdentifierNormalized: { not: '' } },
                { providedAddressRaw: { not: null } },
                { providedAddressNormalized: { not: null } },
                { responseData: { not: Prisma.DbNull } },
                { metadata: { not: Prisma.DbNull } },
              ]
            : []),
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
          ...(minimizePlaintext
            ? [
                { recipientIdentifierInput: { not: '' } },
                { submittedAddressRaw: { not: '' } },
                { responseData: { not: Prisma.DbNull } },
              ]
            : []),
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

function isEmptyJsonObject(value: Prisma.JsonValue) {
  return (
    typeof value === 'object' &&
    value !== null &&
    !Array.isArray(value) &&
    Object.keys(value).length === 0
  );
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
