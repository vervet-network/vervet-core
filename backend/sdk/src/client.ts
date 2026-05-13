import { VervetApiError, VervetPolicyDecisionError } from './errors.js';
import type {
  AttestationBatchSubmissionResponse,
  AttestationSubmissionResponse,
  CoverageAsset,
  CoverageChain,
  CoverageCorridor,
  CoverageCorridorQuery,
  CoverageDemandSignals,
  CoverageDemandSignalsQuery,
  CreateAttestationBatchRequest,
  CreateAttestationRequest,
  EnforcementOptions,
  PaymentIntentVerificationRequest,
  PaymentIntentVerificationResponse,
  PaymentPolicyAction,
  RequestOptions,
  VervetApiEnvelope,
  VerificationReceipt,
  VerificationReceiptValidationResult,
  X402PaymentVerificationRequest,
} from './types.js';

type FetchLike = (input: string | URL, init?: RequestInit) => Promise<Response>;

export interface VervetClientOptions {
  apiKey: string;
  baseUrl: string;
  fetch?: FetchLike;
  headers?: Record<string, string>;
}

export class VervetClient {
  private readonly apiKey: string;
  private readonly baseUrl: string;
  private readonly fetcher: FetchLike;
  private readonly defaultHeaders: Record<string, string>;

  constructor(options: VervetClientOptions) {
    if (!options.apiKey.trim()) {
      throw new Error('VervetClient requires a non-empty apiKey.');
    }

    if (!options.baseUrl.trim()) {
      throw new Error('VervetClient requires a non-empty baseUrl.');
    }

    const fetcher = options.fetch ?? globalThis.fetch;

    if (!fetcher) {
      throw new Error(
        'No fetch implementation is available. Pass fetch in VervetClient options.',
      );
    }

    this.apiKey = options.apiKey;
    this.baseUrl = options.baseUrl.replace(/\/+$/u, '');
    this.fetcher = fetcher;
    this.defaultHeaders = options.headers ?? {};
  }

  verifyPaymentIntent(
    input: PaymentIntentVerificationRequest,
    options: RequestOptions = {},
  ): Promise<PaymentIntentVerificationResponse> {
    return this.post<PaymentIntentVerificationResponse>(
      '/v1/payment-intents/verify',
      input,
      options,
    );
  }

  verifyX402Payment(
    input: X402PaymentVerificationRequest,
    options: RequestOptions = {},
  ): Promise<PaymentIntentVerificationResponse> {
    return this.verifyPaymentIntent(
      {
        ...input,
        intentType: 'X402_PAYMENT',
        policyProfile: input.policyProfile ?? 'AGENT_SAFE',
      },
      options,
    );
  }

  async enforcePaymentIntent(
    input: PaymentIntentVerificationRequest,
    options: EnforcementOptions = {},
  ): Promise<PaymentIntentVerificationResponse> {
    const response = await this.verifyPaymentIntent(input, options);
    return assertAllowed(response, options.allowedActions);
  }

  async enforceX402Payment(
    input: X402PaymentVerificationRequest,
    options: EnforcementOptions = {},
  ): Promise<PaymentIntentVerificationResponse> {
    const response = await this.verifyX402Payment(input, options);
    return assertAllowed(response, options.allowedActions);
  }

  verifyReceipt(
    receipt: VerificationReceipt | Record<string, unknown>,
    options: RequestOptions = {},
  ): Promise<VerificationReceiptValidationResult> {
    return this.post<VerificationReceiptValidationResult>(
      '/v1/verification-receipts/verify',
      { receipt },
      options,
    );
  }

  listCoverageChains(options: RequestOptions = {}): Promise<CoverageChain[]> {
    return this.get<CoverageChain[]>('/v1/coverage/chains', options);
  }

  listCoverageAssets(options: RequestOptions = {}): Promise<CoverageAsset[]> {
    return this.get<CoverageAsset[]>('/v1/coverage/assets', options);
  }

  listCoverageCorridors(
    query: CoverageCorridorQuery = {},
    options: RequestOptions = {},
  ): Promise<CoverageCorridor[]> {
    return this.get<CoverageCorridor[]>(
      `/v1/coverage/corridors${buildQueryString(query)}`,
      options,
    );
  }

  getCoverageCorridor(
    chain: string,
    asset: string,
    options: RequestOptions = {},
  ): Promise<CoverageCorridor> {
    return this.get<CoverageCorridor>(
      `/v1/coverage/corridors/${encodeURIComponent(chain)}/${encodeURIComponent(
        asset,
      )}`,
      options,
    );
  }

  getCoverageDemandSignals(
    query: CoverageDemandSignalsQuery = {},
    options: RequestOptions = {},
  ): Promise<CoverageDemandSignals> {
    return this.get<CoverageDemandSignals>(
      `/v1/data-feed-health/demand-signals${buildCoverageDemandQueryString(
        query,
      )}`,
      options,
    );
  }

  submitAttestation(
    input: CreateAttestationRequest,
    options: RequestOptions = {},
  ): Promise<AttestationSubmissionResponse> {
    return this.post<AttestationSubmissionResponse>(
      '/v1/attestations',
      input,
      withAttestationReplayHeaders(options),
    );
  }

  submitAttestationBatch(
    input: CreateAttestationBatchRequest,
    options: RequestOptions = {},
  ): Promise<AttestationBatchSubmissionResponse> {
    return this.post<AttestationBatchSubmissionResponse>(
      '/v1/attestations/batch',
      input,
      withAttestationReplayHeaders(options),
    );
  }

  private async get<T>(path: string, options: RequestOptions): Promise<T> {
    const response = await this.fetcher(`${this.baseUrl}${path}`, {
      method: 'GET',
      headers: this.buildHeaders(options),
      signal: options.signal,
    });

    return this.readApiResponse<T>(path, response);
  }

  private async post<T>(
    path: string,
    body: unknown,
    options: RequestOptions,
  ): Promise<T> {
    const response = await this.fetcher(`${this.baseUrl}${path}`, {
      method: 'POST',
      headers: this.buildHeaders(options),
      body: JSON.stringify(body),
      signal: options.signal,
    });

    return this.readApiResponse<T>(path, response);
  }

  private async readApiResponse<T>(path: string, response: Response) {
    const responseBody = await readResponseBody(response);

    if (!response.ok) {
      throw new VervetApiError({
        statusCode: response.status,
        path,
        responseBody,
        message: readErrorMessage(responseBody) ?? undefined,
      });
    }

    if (!isApiEnvelope<T>(responseBody)) {
      throw new VervetApiError({
        statusCode: response.status,
        path,
        responseBody,
        message: 'Vervet API returned an unexpected response shape.',
      });
    }

    return responseBody.data;
  }

  private buildHeaders(options: RequestOptions): Record<string, string> {
    return {
      accept: 'application/json',
      'content-type': 'application/json',
      authorization: `Bearer ${this.apiKey}`,
      ...this.defaultHeaders,
      ...(options.idempotencyKey
        ? { 'idempotency-key': options.idempotencyKey }
        : {}),
      ...options.headers,
    };
  }
}

function buildQueryString(query: CoverageCorridorQuery): string {
  const searchParams = new URLSearchParams();

  if (query.chain?.trim()) {
    searchParams.set('chain', query.chain.trim());
  }

  if (query.asset?.trim()) {
    searchParams.set('asset', query.asset.trim());
  }

  const serialized = searchParams.toString();

  return serialized ? `?${serialized}` : '';
}

function buildCoverageDemandQueryString(
  query: CoverageDemandSignalsQuery,
): string {
  const searchParams = new URLSearchParams();

  if (query.windowDays !== undefined) {
    searchParams.set('windowDays', query.windowDays.toString());
  }

  if (query.limit !== undefined) {
    searchParams.set('limit', query.limit.toString());
  }

  const serialized = searchParams.toString();

  return serialized ? `?${serialized}` : '';
}

function withAttestationReplayHeaders(options: RequestOptions): RequestOptions {
  const headers = {
    ...options.headers,
  };

  if (!hasHeader(headers, 'x-request-nonce')) {
    headers['X-Request-Nonce'] = createRequestNonce();
  }

  if (!hasHeader(headers, 'x-request-timestamp')) {
    headers['X-Request-Timestamp'] = new Date().toISOString();
  }

  return {
    ...options,
    headers,
  };
}

function hasHeader(headers: Record<string, string>, name: string): boolean {
  const normalizedName = name.toLowerCase();

  return Object.keys(headers).some(
    (key) => key.toLowerCase() === normalizedName,
  );
}

function createRequestNonce(): string {
  const runtimeCrypto = globalThis.crypto;

  if (runtimeCrypto?.randomUUID) {
    return runtimeCrypto.randomUUID();
  }

  if (runtimeCrypto?.getRandomValues) {
    const bytes = new Uint8Array(16);
    runtimeCrypto.getRandomValues(bytes);

    return Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join(
      '',
    );
  }

  return `${Date.now()}-${Math.random().toString(16).slice(2)}`;
}

export function assertAllowed(
  response: PaymentIntentVerificationResponse,
  allowedActions: PaymentPolicyAction[] = ['ALLOW'],
): PaymentIntentVerificationResponse {
  if (!allowedActions.includes(response.policyDecision.action)) {
    throw new VervetPolicyDecisionError({
      response,
      allowedActions,
    });
  }

  return response;
}

async function readResponseBody(response: Response): Promise<unknown> {
  const text = await response.text();

  if (!text) {
    return null;
  }

  try {
    return JSON.parse(text) as unknown;
  } catch {
    return text;
  }
}

function isApiEnvelope<T>(value: unknown): value is VervetApiEnvelope<T> {
  return (
    typeof value === 'object' &&
    value !== null &&
    'status' in value &&
    'data' in value &&
    (value as { status: unknown }).status === true
  );
}

function readErrorMessage(value: unknown): string | null {
  if (!value || typeof value !== 'object') {
    return null;
  }

  const record = value as Record<string, unknown>;

  if (typeof record.message === 'string') {
    return record.message;
  }

  if (Array.isArray(record.message)) {
    return record.message
      .filter((entry): entry is string => typeof entry === 'string')
      .join('; ');
  }

  if (typeof record.error === 'string') {
    return record.error;
  }

  return null;
}
