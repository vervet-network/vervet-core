-- Store webhook delivery payloads in sealed ciphertext so delivery history does not
-- retain recipient/address payload bodies in raw JSON.

ALTER TABLE "WebhookDelivery"
  ADD COLUMN "payloadCiphertext" TEXT;
