-- Store audit metadata in sealed ciphertext so operational exports and activity feeds can
-- recover details without retaining request context in raw JSON.

ALTER TABLE "AuditLog"
  ADD COLUMN "metadataCiphertext" TEXT;
