CREATE TYPE "DataPartnerImportFormat" AS ENUM ('CSV', 'JSON');

CREATE TYPE "DataPartnerImportStatus" AS ENUM (
  'PREVIEWED',
  'PROCESSING',
  'COMPLETED',
  'COMPLETED_WITH_ERRORS',
  'FAILED'
);

CREATE TYPE "DataPartnerImportRowStatus" AS ENUM (
  'VALID',
  'ACCEPTED',
  'DUPLICATE',
  'FAILED'
);

CREATE TABLE "DataPartnerImportJob" (
  "id" TEXT NOT NULL,
  "partnerId" TEXT NOT NULL,
  "environment" "PartnerEnvironment" NOT NULL DEFAULT 'SANDBOX',
  "createdByUserId" TEXT,
  "format" "DataPartnerImportFormat" NOT NULL,
  "status" "DataPartnerImportStatus" NOT NULL DEFAULT 'PREVIEWED',
  "originalFilename" TEXT,
  "summary" JSONB,
  "submittedAt" TIMESTAMP(3),
  "completedAt" TIMESTAMP(3),
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMP(3) NOT NULL,

  CONSTRAINT "DataPartnerImportJob_pkey" PRIMARY KEY ("id")
);

CREATE TABLE "DataPartnerImportRow" (
  "id" TEXT NOT NULL,
  "jobId" TEXT NOT NULL,
  "rowIndex" INTEGER NOT NULL,
  "status" "DataPartnerImportRowStatus" NOT NULL,
  "sequenceNumber" TEXT,
  "payloadHash" TEXT,
  "attestationId" TEXT,
  "verificationStatus" "VerificationStatus",
  "errorStatusCode" INTEGER,
  "errorMessage" TEXT,
  "payload" JSONB,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMP(3) NOT NULL,

  CONSTRAINT "DataPartnerImportRow_pkey" PRIMARY KEY ("id")
);

CREATE INDEX "DataPartnerImportJob_partnerId_environment_createdAt_idx"
ON "DataPartnerImportJob"("partnerId", "environment", "createdAt");

CREATE INDEX "DataPartnerImportJob_partnerId_status_createdAt_idx"
ON "DataPartnerImportJob"("partnerId", "status", "createdAt");

CREATE UNIQUE INDEX "DataPartnerImportRow_jobId_rowIndex_key"
ON "DataPartnerImportRow"("jobId", "rowIndex");

CREATE INDEX "DataPartnerImportRow_jobId_status_idx"
ON "DataPartnerImportRow"("jobId", "status");

CREATE INDEX "DataPartnerImportRow_payloadHash_idx"
ON "DataPartnerImportRow"("payloadHash");

ALTER TABLE "DataPartnerImportJob"
ADD CONSTRAINT "DataPartnerImportJob_partnerId_fkey"
FOREIGN KEY ("partnerId") REFERENCES "Partner"("id")
ON DELETE CASCADE ON UPDATE CASCADE;

ALTER TABLE "DataPartnerImportJob"
ADD CONSTRAINT "DataPartnerImportJob_createdByUserId_fkey"
FOREIGN KEY ("createdByUserId") REFERENCES "PartnerUser"("id")
ON DELETE SET NULL ON UPDATE CASCADE;

ALTER TABLE "DataPartnerImportRow"
ADD CONSTRAINT "DataPartnerImportRow_jobId_fkey"
FOREIGN KEY ("jobId") REFERENCES "DataPartnerImportJob"("id")
ON DELETE CASCADE ON UPDATE CASCADE;
