export type CirclePaymasterEntryPointVersion = 'V0_7' | 'V0_8';

export interface CirclePaymasterChain {
  chainSlug: string;
  circleSymbol: string;
  environment: 'MAINNET' | 'TESTNET';
  entryPointVersions: Record<CirclePaymasterEntryPointVersion, string | null>;
  surchargeApplies: boolean;
}

const paymasterV07MainnetAddress = '0x6C973eBe80dCD8660841D4356bf15c32460271C9';
const paymasterV07TestnetAddress = '0x31BE08D380A21fc740883c0BC434FcFc88740b58';
const paymasterV08MainnetAddress = '0x0578cFB241215b77442a541325d6A4E6dFE700Ec';
const paymasterV08TestnetAddress = '0x3BA9A96eE3eFf3A69E2B18886AcF52027EFF8966';

const circlePaymasterChainByVervetSlug = new Map<string, CirclePaymasterChain>([
  [
    'arbitrum',
    {
      chainSlug: 'arbitrum',
      circleSymbol: 'ARB',
      environment: 'MAINNET',
      entryPointVersions: {
        V0_7: paymasterV07MainnetAddress,
        V0_8: paymasterV08MainnetAddress,
      },
      surchargeApplies: true,
    },
  ],
  [
    'avalanche',
    {
      chainSlug: 'avalanche',
      circleSymbol: 'AVAX',
      environment: 'MAINNET',
      entryPointVersions: {
        V0_7: null,
        V0_8: paymasterV08MainnetAddress,
      },
      surchargeApplies: false,
    },
  ],
  [
    'base',
    {
      chainSlug: 'base',
      circleSymbol: 'BASE',
      environment: 'MAINNET',
      entryPointVersions: {
        V0_7: paymasterV07MainnetAddress,
        V0_8: paymasterV08MainnetAddress,
      },
      surchargeApplies: true,
    },
  ],
  [
    'base-sepolia',
    {
      chainSlug: 'base-sepolia',
      circleSymbol: 'BASE-SEPOLIA',
      environment: 'TESTNET',
      entryPointVersions: {
        V0_7: paymasterV07TestnetAddress,
        V0_8: paymasterV08TestnetAddress,
      },
      surchargeApplies: true,
    },
  ],
  [
    'ethereum',
    {
      chainSlug: 'ethereum',
      circleSymbol: 'ETH',
      environment: 'MAINNET',
      entryPointVersions: {
        V0_7: null,
        V0_8: paymasterV08MainnetAddress,
      },
      surchargeApplies: false,
    },
  ],
  [
    'ethereum-sepolia',
    {
      chainSlug: 'ethereum-sepolia',
      circleSymbol: 'ETH-SEPOLIA',
      environment: 'TESTNET',
      entryPointVersions: {
        V0_7: null,
        V0_8: paymasterV08TestnetAddress,
      },
      surchargeApplies: false,
    },
  ],
  [
    'optimism',
    {
      chainSlug: 'optimism',
      circleSymbol: 'OP',
      environment: 'MAINNET',
      entryPointVersions: {
        V0_7: null,
        V0_8: paymasterV08MainnetAddress,
      },
      surchargeApplies: false,
    },
  ],
  [
    'polygon',
    {
      chainSlug: 'polygon',
      circleSymbol: 'MATIC',
      environment: 'MAINNET',
      entryPointVersions: {
        V0_7: null,
        V0_8: paymasterV08MainnetAddress,
      },
      surchargeApplies: false,
    },
  ],
  [
    'unichain',
    {
      chainSlug: 'unichain',
      circleSymbol: 'UNI',
      environment: 'MAINNET',
      entryPointVersions: {
        V0_7: null,
        V0_8: paymasterV08MainnetAddress,
      },
      surchargeApplies: false,
    },
  ],
  [
    'arc-testnet',
    {
      chainSlug: 'arc-testnet',
      circleSymbol: 'ARC-TESTNET',
      environment: 'TESTNET',
      entryPointVersions: {
        V0_7: paymasterV07TestnetAddress,
        V0_8: paymasterV08TestnetAddress,
      },
      surchargeApplies: false,
    },
  ],
]);

export function resolveCirclePaymasterChain(
  vervetChainSlug: string,
): CirclePaymasterChain | null {
  return circlePaymasterChainByVervetSlug.get(vervetChainSlug) ?? null;
}

export function listCirclePaymasterChains() {
  return Array.from(circlePaymasterChainByVervetSlug.values());
}
