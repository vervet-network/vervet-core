# x402 Integration Guide

Vervet's x402 adapter verifies the payment recipient before an x402 resource
server accepts or settles a payment. It does not replace the x402 facilitator,
verify signatures, sponsor gas, or submit settlement transactions.

## Payment Recipient Verification

```http
POST /v1/integrations/x402/payments/verify
Authorization: Bearer <secret>
Idempotency-Key: <client-generated-id>
```

Use this route before returning or accepting an x402 payment requirement, or
before passing a payment payload to a facilitator. The route maps the x402
CAIP-2 network to a Vervet chain and verifies that `payTo` matches the intended
recipient, chain, and asset.

```json
{
  "recipientIdentifier": "merchant@example",
  "asset": "USDC",
  "paymentRequirements": {
    "scheme": "exact",
    "network": "eip155:8453",
    "payTo": "0x7777777777777777777777777777777777777777",
    "maxAmountRequired": "1000000",
    "resource": "https://merchant.example/api/premium"
  },
  "clientReference": "payment-001"
}
```

Successful verification returns `readyToAcceptPayment: true` and
`recommendation: "accept_x402_payment"`. Failed verification returns the same
risk signals and recommendation model as Vervet's generic transfer verification.

## Supported Network Mapping

The adapter currently maps these x402 CAIP-2 networks to Vervet chains:

- `eip155:1` -> `ethereum`
- `eip155:10` -> `optimism`
- `eip155:56` -> `bnb-smart-chain`
- `eip155:130` -> `unichain`
- `eip155:137` -> `polygon`
- `eip155:480` -> `world-chain`
- `eip155:8453` -> `base`
- `eip155:84532` -> `base-sepolia`
- `eip155:42161` -> `arbitrum`
- `eip155:43114` -> `avalanche`
- `eip155:11155111` -> `ethereum-sepolia`
- `solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp` -> `solana`
- `algorand:wGHE2Pwdvd7S12BL5FaOP20EGYesN73ktiC1qzkkit8=` -> `algorand`
- `hedera:mainnet` -> `hedera`

For a newly seeded Vervet chain that does not yet have a built-in x402 mapping,
pass both `network` and `chain`. The adapter rejects mismatches when a built-in
mapping already exists.

## Placement In x402 Flow

Vervet should be called before payment acceptance:

1. Resource server prepares an x402 payment requirement.
2. Resource server calls Vervet with `recipientIdentifier`, `asset`, `network`,
   and `payTo`.
3. If Vervet returns `readyToAcceptPayment: true`, the server can return the
   x402 `402 Payment Required` response or continue facilitator verification.
4. If Vervet returns false, refresh or reject the payment requirement.

x402 facilitator `/verify` and `/settle` calls remain outside Vervet.
