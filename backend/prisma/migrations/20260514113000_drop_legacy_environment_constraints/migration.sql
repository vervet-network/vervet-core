-- Earlier environment-scoping migrations introduced partner + environment
-- uniqueness, but some databases may still retain legacy partner-only unique
-- indexes from pre-scoped deployments. Drop them idempotently so sandbox and
-- production records can coexist for the same partner.
ALTER TABLE "Recipient" DROP CONSTRAINT IF EXISTS "Recipient_partnerId_externalRecipientId_key";
DROP INDEX IF EXISTS "Recipient_partnerId_externalRecipientId_key";

ALTER TABLE "RecipientIdentifier" DROP CONSTRAINT IF EXISTS "RecipientIdentifier_partnerId_kind_normalizedValue_key";
DROP INDEX IF EXISTS "RecipientIdentifier_partnerId_kind_normalizedValue_key";

ALTER TABLE "RecipientIdentifier" DROP CONSTRAINT IF EXISTS "RecipientIdentifier_partnerId_kind_normalizedValueBlindIndex_key";
DROP INDEX IF EXISTS "RecipientIdentifier_partnerId_kind_normalizedValueBlindIndex_key";

ALTER TABLE "Attestation" DROP CONSTRAINT IF EXISTS "Attestation_partnerId_sequenceNumber_key";
DROP INDEX IF EXISTS "Attestation_partnerId_sequenceNumber_key";

ALTER TABLE "Attestation" DROP CONSTRAINT IF EXISTS "Attestation_partnerId_payloadHash_key";
DROP INDEX IF EXISTS "Attestation_partnerId_payloadHash_key";
