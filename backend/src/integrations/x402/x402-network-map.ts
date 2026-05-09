export interface X402NetworkMapping {
  network: string;
  chainSlug: string;
  ecosystem: 'EVM' | 'SVM' | 'AVM' | 'HEDERA';
}

const x402NetworkMappings = new Map<string, X402NetworkMapping>(
  [
    ['eip155:1', 'ethereum', 'EVM'],
    ['eip155:10', 'optimism', 'EVM'],
    ['eip155:56', 'bnb-smart-chain', 'EVM'],
    ['eip155:130', 'unichain', 'EVM'],
    ['eip155:137', 'polygon', 'EVM'],
    ['eip155:480', 'world-chain', 'EVM'],
    ['eip155:8453', 'base', 'EVM'],
    ['eip155:84532', 'base-sepolia', 'EVM'],
    ['eip155:42161', 'arbitrum', 'EVM'],
    ['eip155:43114', 'avalanche', 'EVM'],
    ['eip155:11155111', 'ethereum-sepolia', 'EVM'],
    ['solana:5eykt4usfv8p8njdtrepy1vzqkqzkvdp', 'solana', 'SVM'],
    [
      'algorand:wghe2pwdvd7s12bl5faop20egyesn73ktic1qzkkit8=',
      'algorand',
      'AVM',
    ],
    ['hedera:mainnet', 'hedera', 'HEDERA'],
  ].map(([network, chainSlug, ecosystem]) => [
    network,
    {
      network,
      chainSlug,
      ecosystem,
    } as X402NetworkMapping,
  ]),
);

export function resolveX402Network(network: string): X402NetworkMapping | null {
  return x402NetworkMappings.get(normalizeX402Network(network)) ?? null;
}

export function normalizeX402Network(network: string) {
  return network.trim().toLowerCase();
}

export function listX402NetworkMappings() {
  return Array.from(x402NetworkMappings.values());
}
