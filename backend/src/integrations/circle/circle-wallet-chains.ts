export interface CircleWalletChain {
  chainSlug: string;
  circleChainCode: string;
  environment: 'MAINNET' | 'TESTNET';
  supportsWalletTransfers: boolean;
  supportsContractExecution: boolean;
}

const circleWalletChainByVervetSlug = new Map<string, CircleWalletChain>([
  [
    'arbitrum',
    {
      chainSlug: 'arbitrum',
      circleChainCode: 'ARB',
      environment: 'MAINNET',
      supportsWalletTransfers: true,
      supportsContractExecution: true,
    },
  ],
  [
    'avalanche',
    {
      chainSlug: 'avalanche',
      circleChainCode: 'AVAX',
      environment: 'MAINNET',
      supportsWalletTransfers: true,
      supportsContractExecution: true,
    },
  ],
  [
    'base',
    {
      chainSlug: 'base',
      circleChainCode: 'BASE',
      environment: 'MAINNET',
      supportsWalletTransfers: true,
      supportsContractExecution: true,
    },
  ],
  [
    'base-sepolia',
    {
      chainSlug: 'base-sepolia',
      circleChainCode: 'BASE-SEPOLIA',
      environment: 'TESTNET',
      supportsWalletTransfers: true,
      supportsContractExecution: true,
    },
  ],
  [
    'ethereum',
    {
      chainSlug: 'ethereum',
      circleChainCode: 'ETH',
      environment: 'MAINNET',
      supportsWalletTransfers: true,
      supportsContractExecution: true,
    },
  ],
  [
    'ethereum-sepolia',
    {
      chainSlug: 'ethereum-sepolia',
      circleChainCode: 'ETH-SEPOLIA',
      environment: 'TESTNET',
      supportsWalletTransfers: true,
      supportsContractExecution: true,
    },
  ],
  [
    'optimism',
    {
      chainSlug: 'optimism',
      circleChainCode: 'OP',
      environment: 'MAINNET',
      supportsWalletTransfers: true,
      supportsContractExecution: true,
    },
  ],
  [
    'polygon',
    {
      chainSlug: 'polygon',
      circleChainCode: 'MATIC',
      environment: 'MAINNET',
      supportsWalletTransfers: true,
      supportsContractExecution: true,
    },
  ],
  [
    'solana',
    {
      chainSlug: 'solana',
      circleChainCode: 'SOL',
      environment: 'MAINNET',
      supportsWalletTransfers: true,
      supportsContractExecution: false,
    },
  ],
  [
    'unichain',
    {
      chainSlug: 'unichain',
      circleChainCode: 'UNI',
      environment: 'MAINNET',
      supportsWalletTransfers: true,
      supportsContractExecution: true,
    },
  ],
  [
    'arc-testnet',
    {
      chainSlug: 'arc-testnet',
      circleChainCode: 'ARC-TESTNET',
      environment: 'TESTNET',
      supportsWalletTransfers: true,
      supportsContractExecution: true,
    },
  ],
]);

export function resolveCircleWalletChain(
  vervetChainSlug: string,
): CircleWalletChain | null {
  return circleWalletChainByVervetSlug.get(vervetChainSlug) ?? null;
}

export function listCircleWalletChains() {
  return Array.from(circleWalletChainByVervetSlug.values());
}
