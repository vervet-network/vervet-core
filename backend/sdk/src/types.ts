export type PaymentIntentType =
  | 'GENERIC_TRANSFER'
  | 'X402_PAYMENT'
  | 'CIRCLE_TRANSFER';

export type PaymentRail = 'GENERIC' | 'X402' | 'CIRCLE';

export type PaymentPolicyProfile = 'STANDARD' | 'STRICT' | 'AGENT_SAFE';

export type PaymentPolicyAction = 'ALLOW' | 'REVIEW' | 'BLOCK';

export type CoverageChainFamily = 'EVM' | 'TRON' | 'SOLANA' | 'OTHER';

export type CoverageTokenStandard =
  | 'NATIVE'
  | 'ERC20'
  | 'TRC20'
  | 'SPL'
  | 'OTHER';

export type CoverageMemoPolicy = 'NONE' | 'OPTIONAL' | 'REQUIRED';

export type CoverageCircleProduct =
  | 'CCTP'
  | 'BRIDGE_KIT'
  | 'GATEWAY'
  | 'PAYMASTER'
  | 'WALLETS'
  | 'CONTRACTS';

export type CoverageDecisionStatus =
  | 'supported'
  | 'verification_only'
  | 'unsupported_chain'
  | 'unsupported_asset'
  | 'unsupported_corridor'
  | 'requires_memo'
  | 'testnet_only';

export interface CoverageDecision {
  status: CoverageDecisionStatus;
  supported: boolean;
  blocking: boolean;
  verificationSupported: boolean;
  transferSupported: boolean;
  rail: PaymentRail;
  chain: string;
  asset: string;
  corridorId: string | null;
  reason: string;
  flags: string[];
  memoRequired: boolean;
  memoLabel: string | null;
  x402Networks: string[];
  circleProducts: CoverageCircleProduct[];
  circleProduct: CoverageCircleProduct | null;
}

export interface CoverageChain {
  id: string;
  slug: string;
  displayName: string;
  family: CoverageChainFamily;
  caip2: string | null;
  activeCorridorCount: number;
  verificationSupported: boolean;
  paymentIntentSupported: boolean;
  x402Supported: boolean;
  x402Networks: string[];
  circleSupported: boolean;
  circleProducts: CoverageCircleProduct[];
}

export interface CoverageAsset {
  id: string;
  code: string;
  symbol: string;
  displayName: string;
  activeCorridorCount: number;
  verificationSupported: boolean;
  paymentIntentSupported: boolean;
  circleVerificationOnly: boolean;
}

export interface CoverageCorridor {
  id: string;
  chain: {
    id: string;
    slug: string;
    displayName: string;
    family: CoverageChainFamily;
    caip2: string | null;
  };
  asset: {
    id: string;
    code: string;
    symbol: string;
    displayName: string;
  };
  standard: CoverageTokenStandard;
  contractAddress: string | null;
  decimals: number | null;
  memoPolicy: CoverageMemoPolicy;
  memoLabel: string | null;
  memoRequired: boolean;
  verificationSupported: boolean;
  paymentIntentSupported: boolean;
  x402Supported: boolean;
  circleSupported: boolean;
  circleProducts: CoverageCircleProduct[];
  supportLevel: 'ACTIVE_CORRIDOR';
  rails: {
    generic: {
      supported: boolean;
      verificationOnly: boolean;
    };
    x402: {
      supported: boolean;
      verificationOnly: boolean;
      networks: string[];
      ecosystem: string | null;
    };
    circle: {
      supported: boolean;
      verificationOnly: boolean;
      products: CoverageCircleProduct[];
    };
  };
}

export interface CoverageCorridorQuery {
  chain?: string;
  asset?: string;
}

export interface CoverageDemandSignalsQuery {
  windowDays?: number;
  limit?: number;
}

export interface CoverageDemandRankedCount {
  key: string;
  count: number;
}

export interface CoverageDemandRecommendedAction {
  key: string;
  label: string;
  detail: string;
}

export interface CorridorDemandSignal {
  chain: string;
  asset: string;
  requestCount: number;
  requesterPartnerCount: number;
  noMatchCount: number;
  unverifiedCount: number;
  mismatchCount: number;
  ambiguousCount: number;
  blockedCount: number;
  unsupportedAssetNetworkCount: number;
  highRiskCount: number;
  lastRequestedAt: string;
  systemSupported: boolean;
  providerStatus:
    | 'SYSTEM_CORRIDOR_UNSUPPORTED'
    | 'HAS_ACTIVE_DESTINATIONS'
    | 'HAS_ATTESTATIONS_ONLY'
    | 'NO_PROVIDER_COVERAGE';
  providerActiveDestinationCount: number;
  providerActiveAttestationCount: number;
  productAreas: CoverageDemandRankedCount[];
  paymentRails: CoverageDemandRankedCount[];
  integrations: CoverageDemandRankedCount[];
  recommendedAction: CoverageDemandRecommendedAction;
}

export interface RecipientDemandSignal {
  recipientId: string;
  externalRecipientId: string;
  displayName: string | null;
  chain: string;
  asset: string;
  requestCount: number;
  noMatchCount: number;
  unverifiedCount: number;
  mismatchCount: number;
  ambiguousCount: number;
  blockedCount: number;
  unsupportedAssetNetworkCount: number;
  lastRequestedAt: string;
  systemSupported: boolean;
  providerDestinationStatus: 'HAS_ACTIVE_DESTINATION' | 'MISSING_DESTINATION';
  queryTypes: CoverageDemandRankedCount[];
  paymentRails: CoverageDemandRankedCount[];
  recommendedAction: CoverageDemandRecommendedAction;
}

export interface CoverageDemandSignals {
  window: {
    days: number;
    from: string;
    to: string;
    sampledRequestCount: number;
    sampleLimit: number;
  };
  summary: {
    totalDemandRequests: number;
    unsupportedCorridorRequests: number;
    knownRecipientDemandRequests: number;
    uncoveredByProviderRequests: number;
    corridorSignalCount: number;
    recipientSignalCount: number;
  };
  corridorDemand: CorridorDemandSignal[];
  recipientDemand: RecipientDemandSignal[];
}

export interface PaymentIntentPolicyDecision {
  profile: PaymentPolicyProfile;
  action: PaymentPolicyAction;
  matchedRules: string[];
  reason: string;
  requiresReview: boolean;
}

export type PostQuantumEncryptedFieldAlgorithm =
  | 'X25519-ML-KEM-768-AES-256-GCM'
  | 'ML-KEM-768-AES-256-GCM';

export type EncryptedFieldAlgorithm =
  | 'AES-256-GCM'
  | PostQuantumEncryptedFieldAlgorithm;

export interface EncryptedFieldEnvelope {
  alg: EncryptedFieldAlgorithm;
  keyId: string;
  iv: string;
  ciphertext: string;
  authTag?: string;
  aad?: string;
  blindIndex?: string;
  encapsulatedKey?: string;
  encryptedDataKey?: string;
  kmsEncryptionContext?: Record<string, string>;
}

export interface EncryptionPublicKeyDescriptor {
  alg: PostQuantumEncryptedFieldAlgorithm;
  kem: 'X25519-ML-KEM-768' | 'ML-KEM-768';
  aead: 'AES-256-GCM';
  nistStandard: string;
  securityLevel: string;
  publicKey: string;
  publicKeyFingerprint: string;
}

export interface EncryptionPublicKeysResponse {
  keyId: string;
  defaultAlgorithm: 'X25519-ML-KEM-768-AES-256-GCM';
  algorithms: EncryptionPublicKeyDescriptor[];
}

export type SigningKeyAlgorithm =
  | 'ED25519'
  | 'ES256K'
  | 'RSA_PSS_SHA256'
  | 'ML_DSA_65'
  | 'ED25519_ML_DSA_65';

export type AttestationType =
  | 'DESTINATION_ASSIGNMENT'
  | 'DESTINATION_ROTATION'
  | 'DESTINATION_REVOCATION'
  | 'IDENTIFIER_BINDING';

export type IdentifierKind =
  | 'PARTNER_HANDLE'
  | 'PARTNER_UID'
  | 'EMAIL_HASH'
  | 'PHONE_HASH'
  | 'BUSINESS_ID'
  | 'PAYMENT_HANDLE';

export type TokenStandard = 'NATIVE' | 'ERC20' | 'TRC20' | 'SPL' | 'OTHER';

export type AttestationVerificationStatus =
  | 'PENDING'
  | 'VERIFIED'
  | 'FAILED'
  | 'REVOKED'
  | 'EXPIRED';

export interface CreateAttestationRequest {
  partnerSlug: string;
  keyId: string;
  algorithm: SigningKeyAlgorithm;
  attestationType: AttestationType;
  sequenceNumber: number;
  recipientExternalId: string;
  recipientDisplayName?: string;
  recipientIdentifier?: string;
  recipientIdentifierEncrypted?: EncryptedFieldEnvelope;
  identifierKind: IdentifierKind;
  chain: string;
  assetCode: string;
  assetSymbol: string;
  tokenStandard: TokenStandard;
  contractAddress?: string;
  decimals?: number;
  address?: string;
  addressEncrypted?: EncryptedFieldEnvelope;
  memo?: string;
  issuedAt: string;
  effectiveFrom: string;
  expiresAt?: string;
  signature: string;
}

export interface CreateAttestationBatchRequest {
  attestations: CreateAttestationRequest[];
}

export interface AttestationSubmissionResponse {
  id: string;
  partner?: string;
  recipientIdentifier?: string;
  chain?: string;
  asset?: string;
  address?: string;
  status?: AttestationVerificationStatus;
  verificationStatus?: AttestationVerificationStatus;
  sequenceNumber: string;
}

export type AttestationBatchResult =
  | {
      index: number;
      status: 'ACCEPTED' | 'DUPLICATE';
      attestationId: string;
      sequenceNumber: string;
      verificationStatus: AttestationVerificationStatus | null;
    }
  | {
      index: number;
      status: 'FAILED';
      sequenceNumber: string;
      error: {
        statusCode: number;
        message: string;
      };
    };

export interface AttestationBatchSubmissionResponse {
  total: number;
  accepted: number;
  duplicates: number;
  failed: number;
  results: AttestationBatchResult[];
}

export interface VerificationReceipt {
  receiptId: string;
  version: 1;
  issuedAt: string;
  expiresAt: string;
  verificationType: string;
  intentType: string;
  paymentRail: string;
  partnerIdHash: string;
  recipientIdentifierHash: string;
  destinationAddressHash: string;
  sourceChain: string | null;
  destinationChain: string;
  asset: string;
  amount: string | null;
  clientReference: string | null;
  verified: boolean;
  riskLevel: string;
  recommendation: string;
  policyDecision?: Omit<PaymentIntentPolicyDecision, 'reason'> | null;
  signature: string;
}

export interface VerificationReceiptValidationResult {
  valid: boolean;
  expired: boolean;
  signatureValid: boolean;
  malformed: boolean;
  receiptId: string | null;
  issuedAt: string | null;
  expiresAt: string | null;
  verificationType: string | null;
  intentType: string | null;
  paymentRail: string | null;
  destinationChain: string | null;
  asset: string | null;
  verified: boolean | null;
  riskLevel: string | null;
  recommendation: string | null;
  policyDecision: Omit<PaymentIntentPolicyDecision, 'reason'> | null;
}

export interface VervetVerificationResult {
  verified: boolean;
  match: boolean;
  outcome: string;
  riskLevel: string;
  recommendation: string;
  flags: string[];
  coverageDecision?: CoverageDecision | null;
  address?: string;
  chain?: string;
  asset?: string;
  [key: string]: unknown;
}

export interface PaymentIntentVerificationRequest {
  intentType: PaymentIntentType;
  recipientIdentifier?: string;
  recipientIdentifierEncrypted?: EncryptedFieldEnvelope;
  chain?: string;
  sourceChain?: string;
  destinationChain?: string;
  asset?: string;
  destinationAddress?: string;
  destinationAddressEncrypted?: EncryptedFieldEnvelope;
  payTo?: string;
  payToEncrypted?: EncryptedFieldEnvelope;
  amount?: string;
  clientReference?: string;
  policyProfile?: PaymentPolicyProfile;
  circleProduct?: 'CCTP' | 'BRIDGE_KIT' | 'GATEWAY';
  x402Scheme?: string;
  x402Network?: string;
  resource?: string;
  paymentRequirements?: Record<string, unknown>;
  paymentRequirementsEncrypted?: EncryptedFieldEnvelope;
  paymentPayload?: Record<string, unknown>;
  paymentPayloadEncrypted?: EncryptedFieldEnvelope;
  intent?: Record<string, unknown>;
  intentEncrypted?: EncryptedFieldEnvelope;
}

export interface PaymentIntentVerificationResponse {
  integration: 'VERVET';
  verificationType: 'PAYMENT_INTENT';
  intentType: PaymentIntentType;
  paymentRail: PaymentRail;
  recipientIdentifier: string;
  sourceChain: string | null;
  destinationChain: string;
  asset: string;
  destinationAddress: string;
  amount: string | null;
  clientReference: string | null;
  verified: boolean;
  readyToSend: boolean;
  recommendation: string;
  riskLevel: string;
  flags: string[];
  coverageDecision: CoverageDecision | null;
  policyDecision: PaymentIntentPolicyDecision;
  verification: VervetVerificationResult;
  receipt: VerificationReceipt;
  source: {
    type: PaymentRail;
    response: unknown;
  };
}

export interface X402PaymentVerificationRequest {
  recipientIdentifier?: string;
  recipientIdentifierEncrypted?: EncryptedFieldEnvelope;
  asset?: string;
  chain?: string;
  x402Network?: string;
  x402Scheme?: string;
  payTo?: string;
  payToEncrypted?: EncryptedFieldEnvelope;
  amount?: string;
  resource?: string;
  clientReference?: string;
  policyProfile?: PaymentPolicyProfile;
  paymentRequirements?: Record<string, unknown>;
  paymentRequirementsEncrypted?: EncryptedFieldEnvelope;
  paymentPayload?: Record<string, unknown>;
  paymentPayloadEncrypted?: EncryptedFieldEnvelope;
}

export interface RequestOptions {
  idempotencyKey?: string;
  signal?: AbortSignal;
  headers?: Record<string, string>;
}

export interface EnforcementOptions extends RequestOptions {
  allowedActions?: PaymentPolicyAction[];
}

export interface VervetApiEnvelope<T> {
  status: true;
  data: T;
}
