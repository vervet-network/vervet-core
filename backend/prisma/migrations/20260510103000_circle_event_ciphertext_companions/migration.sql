ALTER TABLE "CircleIntegrationEvent"
ADD COLUMN "amountCiphertext" TEXT,
ADD COLUMN "clientReferenceCiphertext" TEXT,
ADD COLUMN "idempotencyKeyCiphertext" TEXT,
ADD COLUMN "metadataCiphertext" TEXT;
