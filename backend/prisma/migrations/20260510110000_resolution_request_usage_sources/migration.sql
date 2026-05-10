ALTER TABLE "ResolutionRequest"
  ADD COLUMN "sourceProductArea" TEXT,
  ADD COLUMN "sourcePaymentRail" TEXT,
  ADD COLUMN "sourceIntegration" TEXT,
  ADD COLUMN "sourceIntentType" TEXT;

CREATE INDEX "ResolutionRequest_partner_source_area_requested_idx"
  ON "ResolutionRequest"("requesterPartnerId", "sourceProductArea", "requestedAt");

CREATE INDEX "ResolutionRequest_partner_payment_rail_requested_idx"
  ON "ResolutionRequest"("requesterPartnerId", "sourcePaymentRail", "requestedAt");

CREATE INDEX "ResolutionRequest_partner_integration_requested_idx"
  ON "ResolutionRequest"("requesterPartnerId", "sourceIntegration", "requestedAt");
