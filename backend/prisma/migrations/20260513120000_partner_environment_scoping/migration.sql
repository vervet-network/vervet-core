-- CreateEnum
CREATE TYPE "PartnerEnvironment" AS ENUM ('SANDBOX', 'PRODUCTION');

-- Add environment columns. New rows default to sandbox.
ALTER TABLE "PartnerApiCredential" ADD COLUMN "environment" "PartnerEnvironment" NOT NULL DEFAULT 'SANDBOX';
ALTER TABLE "Recipient" ADD COLUMN "environment" "PartnerEnvironment" NOT NULL DEFAULT 'SANDBOX';
ALTER TABLE "RecipientIdentifier" ADD COLUMN "environment" "PartnerEnvironment" NOT NULL DEFAULT 'SANDBOX';
ALTER TABLE "RecipientDestination" ADD COLUMN "environment" "PartnerEnvironment" NOT NULL DEFAULT 'SANDBOX';
ALTER TABLE "Attestation" ADD COLUMN "environment" "PartnerEnvironment" NOT NULL DEFAULT 'SANDBOX';
ALTER TABLE "ResolutionRequest" ADD COLUMN "environment" "PartnerEnvironment" NOT NULL DEFAULT 'SANDBOX';
ALTER TABLE "CircleIntegrationEvent" ADD COLUMN "environment" "PartnerEnvironment" NOT NULL DEFAULT 'SANDBOX';
ALTER TABLE "ResolutionBatchRun" ADD COLUMN "environment" "PartnerEnvironment" NOT NULL DEFAULT 'SANDBOX';
ALTER TABLE "WebhookEndpoint" ADD COLUMN "environment" "PartnerEnvironment" NOT NULL DEFAULT 'SANDBOX';
ALTER TABLE "WebhookDelivery" ADD COLUMN "environment" "PartnerEnvironment" NOT NULL DEFAULT 'SANDBOX';

-- Preserve historical production rows for partners already production-enabled.
UPDATE "PartnerApiCredential" item
SET "environment" = 'PRODUCTION'
FROM "Partner" partner
WHERE item."partnerId" = partner."id" AND partner."productionEnabled" = true;

UPDATE "Recipient" item
SET "environment" = 'PRODUCTION'
FROM "Partner" partner
WHERE item."partnerId" = partner."id" AND partner."productionEnabled" = true;

UPDATE "RecipientIdentifier" item
SET "environment" = recipient."environment"
FROM "Recipient" recipient
WHERE item."recipientId" = recipient."id";

UPDATE "RecipientDestination" item
SET "environment" = recipient."environment"
FROM "Recipient" recipient
WHERE item."recipientId" = recipient."id";

UPDATE "Attestation" item
SET "environment" = 'PRODUCTION'
FROM "Partner" partner
WHERE item."partnerId" = partner."id" AND partner."productionEnabled" = true;

UPDATE "ResolutionRequest" item
SET "environment" = 'PRODUCTION'
FROM "Partner" partner
WHERE item."requesterPartnerId" = partner."id" AND partner."productionEnabled" = true;

UPDATE "CircleIntegrationEvent" item
SET "environment" = 'PRODUCTION'
FROM "Partner" partner
WHERE item."partnerId" = partner."id" AND partner."productionEnabled" = true;

UPDATE "ResolutionBatchRun" item
SET "environment" = 'PRODUCTION'
FROM "Partner" partner
WHERE item."partnerId" = partner."id" AND partner."productionEnabled" = true;

UPDATE "WebhookEndpoint" item
SET "environment" = 'PRODUCTION'
FROM "Partner" partner
WHERE item."partnerId" = partner."id" AND partner."productionEnabled" = true;

UPDATE "WebhookDelivery" item
SET "environment" = endpoint."environment"
FROM "WebhookEndpoint" endpoint
WHERE item."endpointId" = endpoint."id";

-- Replace partner-only uniqueness with partner + environment uniqueness.
ALTER TABLE "Recipient" DROP CONSTRAINT IF EXISTS "Recipient_partnerId_externalRecipientId_key";
ALTER TABLE "RecipientIdentifier" DROP CONSTRAINT IF EXISTS "RecipientIdentifier_partnerId_kind_normalizedValue_key";
ALTER TABLE "RecipientIdentifier" DROP CONSTRAINT IF EXISTS "RecipientIdentifier_partnerId_kind_normalizedValueBlindIndex_key";
ALTER TABLE "RecipientDestination" DROP CONSTRAINT IF EXISTS "RecipientDestination_recipientId_assetNetworkId_addressNormalized_memoValue_key";
DROP INDEX IF EXISTS "RecipientDestination_recipientId_assetNetworkId_addressNorm_key";
DROP INDEX IF EXISTS "RecipientDestination_addr_blind_uq";
ALTER TABLE "Attestation" DROP CONSTRAINT IF EXISTS "Attestation_partnerId_sequenceNumber_key";
ALTER TABLE "Attestation" DROP CONSTRAINT IF EXISTS "Attestation_partnerId_payloadHash_key";

ALTER TABLE "Recipient"
  ADD CONSTRAINT "Recipient_partnerId_environment_externalRecipientId_key"
  UNIQUE ("partnerId", "environment", "externalRecipientId");

ALTER TABLE "RecipientIdentifier"
  ADD CONSTRAINT "RecipientIdentifier_partner_env_kind_value_uq"
  UNIQUE ("partnerId", "environment", "kind", "normalizedValue");

ALTER TABLE "RecipientIdentifier"
  ADD CONSTRAINT "RecipientIdentifier_partner_env_kind_blind_uq"
  UNIQUE ("partnerId", "environment", "kind", "normalizedValueBlindIndex");

CREATE UNIQUE INDEX "RecipientDestination_env_address_uq"
  ON "RecipientDestination"("recipientId", "environment", "assetNetworkId", "addressNormalized", "memoValue");

CREATE UNIQUE INDEX "RecipientDestination_addr_blind_uq"
  ON "RecipientDestination"("recipientId", "environment", "assetNetworkId", "addressNormalizedBlindIndex", "memoValue");

ALTER TABLE "Attestation"
  ADD CONSTRAINT "Attestation_partnerId_environment_sequenceNumber_key"
  UNIQUE ("partnerId", "environment", "sequenceNumber");

ALTER TABLE "Attestation"
  ADD CONSTRAINT "Attestation_partnerId_environment_payloadHash_key"
  UNIQUE ("partnerId", "environment", "payloadHash");

-- Environment-aware indexes for routing, billing, and operations views.
CREATE INDEX "PartnerApiCredential_partnerId_environment_status_idx"
  ON "PartnerApiCredential"("partnerId", "environment", "status");

CREATE INDEX "Recipient_partnerId_environment_status_idx"
  ON "Recipient"("partnerId", "environment", "status");

CREATE INDEX "RecipientIdentifier_partnerId_environment_status_idx"
  ON "RecipientIdentifier"("partnerId", "environment", "status");

CREATE INDEX "RecipientDestination_environment_assetNetworkId_status_idx"
  ON "RecipientDestination"("environment", "assetNetworkId", "status");

CREATE INDEX "Attestation_partnerId_environment_attestationType_issuedAt_idx"
  ON "Attestation"("partnerId", "environment", "attestationType", "issuedAt");

CREATE INDEX "ResolutionRequest_partner_env_requested_idx"
  ON "ResolutionRequest"("requesterPartnerId", "environment", "requestedAt");

CREATE INDEX "CircleIntegrationEvent_partnerId_environment_createdAt_idx"
  ON "CircleIntegrationEvent"("partnerId", "environment", "createdAt");

CREATE INDEX "ResolutionBatchRun_partnerId_environment_createdAt_idx"
  ON "ResolutionBatchRun"("partnerId", "environment", "createdAt");

CREATE INDEX "WebhookEndpoint_partnerId_environment_status_idx"
  ON "WebhookEndpoint"("partnerId", "environment", "status");

CREATE INDEX "WebhookDelivery_environment_status_nextAttemptAt_idx"
  ON "WebhookDelivery"("environment", "status", "nextAttemptAt");
