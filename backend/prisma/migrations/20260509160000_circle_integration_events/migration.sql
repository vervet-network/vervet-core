-- CreateTable
CREATE TABLE "CircleIntegrationEvent" (
    "id" TEXT NOT NULL,
    "partnerId" TEXT,
    "product" TEXT NOT NULL,
    "eventType" TEXT NOT NULL,
    "mode" TEXT,
    "sourceChain" TEXT NOT NULL,
    "destinationChain" TEXT NOT NULL,
    "assetSymbol" TEXT NOT NULL,
    "amount" TEXT,
    "clientReference" TEXT,
    "idempotencyKey" TEXT,
    "readyToInitiate" BOOLEAN NOT NULL DEFAULT false,
    "verified" BOOLEAN NOT NULL DEFAULT false,
    "match" BOOLEAN,
    "riskLevel" "RiskLevel",
    "recommendation" TEXT,
    "metadata" JSONB,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "CircleIntegrationEvent_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "CircleIntegrationEvent_partnerId_createdAt_idx" ON "CircleIntegrationEvent"("partnerId", "createdAt");

-- CreateIndex
CREATE INDEX "CircleIntegrationEvent_partnerId_product_createdAt_idx" ON "CircleIntegrationEvent"("partnerId", "product", "createdAt");

-- CreateIndex
CREATE INDEX "CircleIntegrationEvent_partnerId_sourceChain_destinationChain_createdAt_idx" ON "CircleIntegrationEvent"("partnerId", "sourceChain", "destinationChain", "createdAt");

-- CreateIndex
CREATE INDEX "CircleIntegrationEvent_assetSymbol_createdAt_idx" ON "CircleIntegrationEvent"("assetSymbol", "createdAt");

-- AddForeignKey
ALTER TABLE "CircleIntegrationEvent" ADD CONSTRAINT "CircleIntegrationEvent_partnerId_fkey" FOREIGN KEY ("partnerId") REFERENCES "Partner"("id") ON DELETE SET NULL ON UPDATE CASCADE;
