-- Blind-index companions used by the plaintext-minimized write path.
-- Existing plaintext indexes remain during transition for legacy rows and rollback safety.

ALTER TABLE "Attestation"
  ADD COLUMN "recipientIdentifierSnapshotBlindIndex" TEXT,
  ADD COLUMN "addressNormalizedBlindIndex" TEXT;

ALTER TABLE "ResolutionRequest"
  ADD COLUMN "recipientIdentifierNormalizedBlindIndex" TEXT,
  ADD COLUMN "providedAddressNormalizedBlindIndex" TEXT;

CREATE INDEX "Attestation_partner_recipient_blind_idx"
  ON "Attestation"("partnerId", "recipientIdentifierSnapshotBlindIndex");

CREATE INDEX "Attestation_address_blind_idx"
  ON "Attestation"("addressNormalizedBlindIndex");

CREATE INDEX "ResolutionRequest_recipient_blind_requested_idx"
  ON "ResolutionRequest"("recipientIdentifierNormalizedBlindIndex", "requestedAt");

CREATE INDEX "ResolutionRequest_partner_recipient_blind_requested_idx"
  ON "ResolutionRequest"("requesterPartnerId", "recipientIdentifierNormalizedBlindIndex", "requestedAt");
