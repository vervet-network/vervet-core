-- Allow registry plaintext fields to be minimized after ciphertext and blind-index companions exist.
-- Legacy uniqueness constraints stay in place for existing rows; nullable plaintext fields allow
-- new minimized rows to rely on blind-index uniqueness instead.

ALTER TABLE "RecipientIdentifier"
  ALTER COLUMN "rawValue" DROP NOT NULL,
  ALTER COLUMN "normalizedValue" DROP NOT NULL;

ALTER TABLE "RecipientDestination"
  ALTER COLUMN "addressRaw" DROP NOT NULL,
  ALTER COLUMN "addressNormalized" DROP NOT NULL;
