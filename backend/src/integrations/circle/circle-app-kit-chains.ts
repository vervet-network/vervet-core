export interface CircleAppKitChain {
  chainSlug: string;
  circleName: string;
  environment: 'MAINNET' | 'TESTNET';
}

const circleAppKitChainByVervetSlug = new Map<string, CircleAppKitChain>([
  [
    'arbitrum',
    { chainSlug: 'arbitrum', circleName: 'Arbitrum', environment: 'MAINNET' },
  ],
  [
    'avalanche',
    { chainSlug: 'avalanche', circleName: 'Avalanche', environment: 'MAINNET' },
  ],
  ['base', { chainSlug: 'base', circleName: 'Base', environment: 'MAINNET' }],
  [
    'base-sepolia',
    {
      chainSlug: 'base-sepolia',
      circleName: 'Base_Sepolia',
      environment: 'TESTNET',
    },
  ],
  [
    'ethereum',
    { chainSlug: 'ethereum', circleName: 'Ethereum', environment: 'MAINNET' },
  ],
  [
    'ethereum-sepolia',
    {
      chainSlug: 'ethereum-sepolia',
      circleName: 'Ethereum_Sepolia',
      environment: 'TESTNET',
    },
  ],
  [
    'optimism',
    { chainSlug: 'optimism', circleName: 'Optimism', environment: 'MAINNET' },
  ],
  [
    'polygon',
    { chainSlug: 'polygon', circleName: 'Polygon', environment: 'MAINNET' },
  ],
  [
    'solana',
    { chainSlug: 'solana', circleName: 'Solana', environment: 'MAINNET' },
  ],
  [
    'unichain',
    { chainSlug: 'unichain', circleName: 'Unichain', environment: 'MAINNET' },
  ],
  [
    'world-chain',
    {
      chainSlug: 'world-chain',
      circleName: 'World_Chain',
      environment: 'MAINNET',
    },
  ],
  [
    'arc-testnet',
    {
      chainSlug: 'arc-testnet',
      circleName: 'Arc_Testnet',
      environment: 'TESTNET',
    },
  ],
]);

export function resolveCircleAppKitChain(
  vervetChainSlug: string,
): string | null {
  return resolveCircleAppKitChainMetadata(vervetChainSlug)?.circleName ?? null;
}

export function resolveCircleAppKitChainMetadata(
  vervetChainSlug: string,
): CircleAppKitChain | null {
  return circleAppKitChainByVervetSlug.get(vervetChainSlug) ?? null;
}

export function listCircleAppKitVervetChainSlugs() {
  return Array.from(circleAppKitChainByVervetSlug.keys());
}

export function listCircleAppKitChains() {
  return Array.from(circleAppKitChainByVervetSlug.values());
}
