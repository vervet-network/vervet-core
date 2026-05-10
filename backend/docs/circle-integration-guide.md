# Circle Integration Guide

Vervet remains a chain and asset-network agnostic verification layer. Circle
integration routes are adapters that run Vervet verification before a Circle
workflow is prepared or initiated.

## Supported Circle Workflows

- Pre-send verification for CCTP and Bridge Kit USDC transfers.
- Bridge Kit transfer planning, estimation, and execution through Circle App Kit.
- CCTP V2 transfer planning with Circle domain IDs and SDK/API-ready payloads.
- Gateway transfer planning with source/destination domain mapping and
  API-ready balance, estimate, and transfer payloads.
- Paymaster user-operation planning with USDC permit and EntryPoint metadata.
- Circle Wallets reference send planning for verified USDC recipients.
- Circle Contracts execution planning for verified recipients on supported EVM
  chains.
- Arc Testnet USDC transfer planning for same-environment testnet corridors.
- EURC destination verification through the generic Vervet verification API,
  including Arc Testnet EURC.

Circle transfer wrappers are USDC-only. EURC is verification-only unless Circle
exposes a compatible EURC transfer rail. Tron is supported by Vervet's generic
verification model for TRX/USDT/USDC corridors, but Circle CCTP and Bridge Kit
routes do not currently enable Tron transfer plans.

## Pre-Send Verification

```http
POST /v1/integrations/circle/pre-send-verification
Authorization: Bearer <secret>
Idempotency-Key: <client-generated-id>
```

```json
{
  "product": "CCTP",
  "sourceChain": "ethereum",
  "destinationChain": "base",
  "asset": "USDC",
  "recipientIdentifier": "merchant@example",
  "destinationAddress": "0x1111111111111111111111111111111111111111",
  "amount": "25.50",
  "clientReference": "transfer-001"
}
```

Use `readyToInitiate: true` and `recommendation:
"initiate_circle_transfer"` as the gate before preparing or initiating a Circle
transfer.

Circle responses include `coverageDecision` for the source and destination
corridors. If a chain, asset, or Circle product is only verification coverage,
the adapter blocks the transfer plan with the relevant coverage status instead
of returning an SDK/API payload that cannot safely move funds.

Circle transfer adapters are environment-aware. Mainnet chains can plan against
mainnet chains, and Arc Testnet can plan against supported testnet chains such
as Base Sepolia and Ethereum Sepolia. Mixed mainnet-to-testnet plans are blocked.

## Encrypted Submission And Event Storage

Partners with encrypted submission enabled can send `recipientIdentifier` and
`destinationAddress` as encrypted envelopes on direct Circle routes:

- `/v1/integrations/circle/pre-send-verification`
- `/v1/integrations/circle/bridge-kit/transfers`
- `/v1/integrations/circle/cctp/transfers`
- `/v1/integrations/circle/gateway/transfers`
- `/v1/integrations/circle/paymaster/user-operations`
- `/v1/integrations/circle/wallets/transfers`
- `/v1/integrations/circle/contracts/executions`

Use `recipientIdentifierEncrypted` and `destinationAddressEncrypted` instead of
the plaintext fields:

```json
{
  "sourceChain": "ethereum",
  "destinationChain": "base",
  "asset": "USDC",
  "recipientIdentifierEncrypted": {
    "alg": "AES-256-GCM",
    "keyId": "partner-key-2026-05",
    "iv": "...",
    "ciphertext": "...",
    "encryptedDataKey": "..."
  },
  "destinationAddressEncrypted": {
    "alg": "AES-256-GCM",
    "keyId": "partner-key-2026-05",
    "iv": "...",
    "ciphertext": "...",
    "encryptedDataKey": "..."
  },
  "amount": "25.50"
}
```

`encryptedDataKey` is required only for enterprise BYOK partners. Vervet uses
the partner's configured AWS KMS customer key to decrypt that data key before
opening the encrypted recipient or destination value.

Circle adapter event rows minimize sensitive fields at rest. Amount,
client reference, idempotency key, and metadata are written to ciphertext
companion columns and the plaintext event columns are left empty. Resolution
logs continue to store recipient/address inputs, response data, and metadata in
ciphertext companion columns.

## Bridge Kit

```http
POST /v1/integrations/circle/bridge-kit/transfers
Authorization: Bearer <secret>
Idempotency-Key: <client-generated-id>
```

`mode: "PREPARE"` returns an SDK-ready `AppKit.bridge` plan without calling
Circle. `mode: "ESTIMATE"` calls `AppKit.estimateBridge`. `mode: "EXECUTE"`
calls `AppKit.bridge`. Estimate and execute require `circleWallets`
credentials in the request; Vervet uses them for the request only and does not
store them.

```json
{
  "sourceChain": "ethereum",
  "destinationChain": "base",
  "asset": "USDC",
  "recipientIdentifier": "merchant@example",
  "destinationAddress": "0x1111111111111111111111111111111111111111",
  "amount": "25.50",
  "mode": "PREPARE",
  "bridgeConfig": {
    "transferSpeed": "FAST",
    "maxFee": "0.25"
  }
}
```

## CCTP

```http
POST /v1/integrations/circle/cctp/transfers
Authorization: Bearer <secret>
Idempotency-Key: <client-generated-id>
```

The CCTP wrapper returns a CCTP V2 send plan that includes:

- source and destination Circle domain IDs
- verified recipient address
- EVM `bytes32` mint recipient when applicable
- source USDC burn token address
- `TokenMessengerV2.depositForBurn` parameters
- Iris fee and message API paths
- `MessageTransmitterV2.receiveMessage` parameters

Arc Testnet uses Circle CCTP domain `26` and the testnet CCTP contract set.

```json
{
  "sourceChain": "ethereum",
  "destinationChain": "base",
  "asset": "USDC",
  "recipientIdentifier": "merchant@example",
  "destinationAddress": "0x1111111111111111111111111111111111111111",
  "amount": "25.50",
  "finality": "FAST",
  "maxFee": "500"
}
```

## Gateway

```http
POST /v1/integrations/circle/gateway/transfers
Authorization: Bearer <secret>
Idempotency-Key: <client-generated-id>
```

The Gateway wrapper returns a unified-balance USDC send plan that includes:

- source and destination Gateway domains
- verified destination recipient
- Gateway wallet and minter contract addresses
- source and destination USDC token addresses
- API-ready `/v1/balances`, `/v1/estimate`, and `/v1/transfer` payloads

```json
{
  "sourceChain": "base-sepolia",
  "destinationChain": "arc-testnet",
  "asset": "USDC",
  "recipientIdentifier": "merchant@example",
  "destinationAddress": "0x3333333333333333333333333333333333333333",
  "depositorAddress": "0x5555555555555555555555555555555555555555",
  "amount": "10.25"
}
```

## Paymaster

```http
POST /v1/integrations/circle/paymaster/user-operations
Authorization: Bearer <secret>
Idempotency-Key: <client-generated-id>
```

The Paymaster wrapper verifies the recipient on the target chain, selects the
Circle Paymaster contract for the requested EntryPoint version, and returns a
USDC permit template plus user-operation patch data.

```json
{
  "chain": "base",
  "asset": "USDC",
  "recipientIdentifier": "merchant@example",
  "destinationAddress": "0x1111111111111111111111111111111111111111",
  "senderAddress": "0x6666666666666666666666666666666666666666",
  "amount": "1.50",
  "entryPointVersion": "V0_8"
}
```

## Wallets

```http
POST /v1/integrations/circle/wallets/transfers
Authorization: Bearer <secret>
Idempotency-Key: <client-generated-id>
```

The Wallets wrapper verifies the destination and returns a Circle
developer-controlled wallet `transfer` request body. Vervet does not store
Circle credentials or entity secret ciphertext.

```json
{
  "chain": "base",
  "asset": "USDC",
  "recipientIdentifier": "merchant@example",
  "destinationAddress": "0x1111111111111111111111111111111111111111",
  "walletId": "wallet-id",
  "amount": "2.00",
  "feeLevel": "MEDIUM"
}
```

## Contracts

```http
POST /v1/integrations/circle/contracts/executions
Authorization: Bearer <secret>
Idempotency-Key: <client-generated-id>
```

The Contracts wrapper verifies the recipient before returning a Circle Wallets
contract-execution request body. Use `abiFunctionSignature` and
`abiParameters`, or pass raw `callData`.

```json
{
  "chain": "base",
  "asset": "USDC",
  "recipientIdentifier": "merchant@example",
  "destinationAddress": "0x1111111111111111111111111111111111111111",
  "contractAddress": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
  "abiFunctionSignature": "transfer(address,uint256)",
  "abiParameters": ["0x1111111111111111111111111111111111111111", "1000000"],
  "walletId": "wallet-id"
}
```

## EURC Verification

EURC uses the generic verification route:

```http
POST /v1/resolution/verify
Authorization: Bearer <secret>
```

```json
{
  "recipientIdentifier": "merchant@example",
  "chain": "base",
  "asset": "EURC",
  "address": "0x2222222222222222222222222222222222222222"
}
```

## Analytics

```http
GET /v1/integrations/circle/analytics?days=30
Authorization: Bearer <secret>
```

Analytics are partner-scoped and include USDC/EURC verification volume,
verification rate, destination-chain distribution, and enabled Circle coverage
for Bridge Kit, CCTP, Gateway, Paymaster, Wallets, Contracts, USDC, and EURC.
Circle adapter routes also write integration events, so analytics include
source-to-destination funnel counts by product, event type, and corridor.
