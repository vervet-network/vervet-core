export interface CircleGatewayDomain {
  chainSlug: string;
  circleName: string;
  environment: 'MAINNET' | 'TESTNET';
  domain: number;
  supportedChainName?: string;
  nanopaymentsSupported: boolean;
  walletContractAddress: string;
  minterContractAddress: string;
}

const mainnetWalletContractAddress =
  '0x77777777Dcc4d5A8B6E418Fd04D8997ef11000eE';
const mainnetMinterContractAddress =
  '0x2222222d7164433c4C09B0b0D809a9b52C04C205';
const testnetWalletContractAddress =
  '0x0077777d7EBA4688BDeF3E311b846F25870A19B9';
const testnetMinterContractAddress =
  '0x0022222ABE238Cc2C7Bb1f21003F0a260052475B';

const circleGatewayDomainByVervetSlug = new Map<string, CircleGatewayDomain>([
  [
    'ethereum',
    {
      chainSlug: 'ethereum',
      circleName: 'Ethereum',
      environment: 'MAINNET',
      domain: 0,
      nanopaymentsSupported: true,
      walletContractAddress: mainnetWalletContractAddress,
      minterContractAddress: mainnetMinterContractAddress,
    },
  ],
  [
    'ethereum-sepolia',
    {
      chainSlug: 'ethereum-sepolia',
      circleName: 'Ethereum Sepolia',
      environment: 'TESTNET',
      domain: 0,
      supportedChainName: 'sepolia',
      nanopaymentsSupported: true,
      walletContractAddress: testnetWalletContractAddress,
      minterContractAddress: testnetMinterContractAddress,
    },
  ],
  [
    'avalanche',
    {
      chainSlug: 'avalanche',
      circleName: 'Avalanche',
      environment: 'MAINNET',
      domain: 1,
      nanopaymentsSupported: true,
      walletContractAddress: mainnetWalletContractAddress,
      minterContractAddress: mainnetMinterContractAddress,
    },
  ],
  [
    'optimism',
    {
      chainSlug: 'optimism',
      circleName: 'OP Mainnet',
      environment: 'MAINNET',
      domain: 2,
      nanopaymentsSupported: true,
      walletContractAddress: mainnetWalletContractAddress,
      minterContractAddress: mainnetMinterContractAddress,
    },
  ],
  [
    'arbitrum',
    {
      chainSlug: 'arbitrum',
      circleName: 'Arbitrum',
      environment: 'MAINNET',
      domain: 3,
      nanopaymentsSupported: true,
      walletContractAddress: mainnetWalletContractAddress,
      minterContractAddress: mainnetMinterContractAddress,
    },
  ],
  [
    'base',
    {
      chainSlug: 'base',
      circleName: 'Base',
      environment: 'MAINNET',
      domain: 6,
      nanopaymentsSupported: true,
      walletContractAddress: mainnetWalletContractAddress,
      minterContractAddress: mainnetMinterContractAddress,
    },
  ],
  [
    'base-sepolia',
    {
      chainSlug: 'base-sepolia',
      circleName: 'Base Sepolia',
      environment: 'TESTNET',
      domain: 6,
      supportedChainName: 'baseSepolia',
      nanopaymentsSupported: true,
      walletContractAddress: testnetWalletContractAddress,
      minterContractAddress: testnetMinterContractAddress,
    },
  ],
  [
    'polygon',
    {
      chainSlug: 'polygon',
      circleName: 'Polygon PoS',
      environment: 'MAINNET',
      domain: 7,
      nanopaymentsSupported: true,
      walletContractAddress: mainnetWalletContractAddress,
      minterContractAddress: mainnetMinterContractAddress,
    },
  ],
  [
    'unichain',
    {
      chainSlug: 'unichain',
      circleName: 'Unichain',
      environment: 'MAINNET',
      domain: 10,
      nanopaymentsSupported: true,
      walletContractAddress: mainnetWalletContractAddress,
      minterContractAddress: mainnetMinterContractAddress,
    },
  ],
  [
    'world-chain',
    {
      chainSlug: 'world-chain',
      circleName: 'World Chain',
      environment: 'MAINNET',
      domain: 14,
      nanopaymentsSupported: true,
      walletContractAddress: mainnetWalletContractAddress,
      minterContractAddress: mainnetMinterContractAddress,
    },
  ],
  [
    'arc-testnet',
    {
      chainSlug: 'arc-testnet',
      circleName: 'Arc Testnet',
      environment: 'TESTNET',
      domain: 26,
      supportedChainName: 'arcTestnet',
      nanopaymentsSupported: true,
      walletContractAddress: testnetWalletContractAddress,
      minterContractAddress: testnetMinterContractAddress,
    },
  ],
]);

export function resolveCircleGatewayDomain(
  vervetChainSlug: string,
): CircleGatewayDomain | null {
  return circleGatewayDomainByVervetSlug.get(vervetChainSlug) ?? null;
}

export function listCircleGatewayVervetChainSlugs() {
  return Array.from(circleGatewayDomainByVervetSlug.keys());
}

export function listCircleGatewayDomains() {
  return Array.from(circleGatewayDomainByVervetSlug.values());
}
