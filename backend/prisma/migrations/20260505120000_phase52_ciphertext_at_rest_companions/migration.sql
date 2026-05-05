-- Add ciphertext companion columns for sensitive attestation and resolution records.
-- Plaintext columns remain for transitional compatibility and indexed lookup fields.

ALTER TABLE "Attestation"
  ADD COLUMN "recipientIdentifierSnapshotCiphertext" TEXT,
  ADD COLUMN "displayNameSnapshotCiphertext" TEXT,
  ADD COLUMN "addressRawCiphertext" TEXT,
  ADD COLUMN "canonicalPayloadCiphertext" TEXT,
  ADD COLUMN "payloadCiphertext" TEXT;

ALTER TABLE "ResolutionRequest"
  ADD COLUMN "recipientIdentifierInputCiphertext" TEXT,
  ADD COLUMN "providedAddressRawCiphertext" TEXT,
  ADD COLUMN "responseDataCiphertext" TEXT,
  ADD COLUMN "metadataCiphertext" TEXT;

ALTER TABLE "ResolutionBatchRow"
  ADD COLUMN "recipientIdentifierInputCiphertext" TEXT,
  ADD COLUMN "submittedAddressRawCiphertext" TEXT,
  ADD COLUMN "responseDataCiphertext" TEXT;
