export interface CircleCctpDomain {
  chainSlug: string;
  circleName: string;
  environment: 'MAINNET' | 'TESTNET';
  domain: number;
  supportsUsdc: boolean;
  supportsFastTransferAsSource: boolean;
  forwardingServiceSupported: boolean;
  tokenMessengerV2Address: string | null;
  messageTransmitterV2Address: string | null;
}

const evmTokenMessengerV2Address = '0x28b5a0e9C621a5BadaA536219b3a228C8168cf5d';
const evmMessageTransmitterV2Address =
  '0x81D40F21F12A8F0E3252Bccb954D722d4c464B64';
const evmTestnetTokenMessengerV2Address =
  '0x8FE6B999Dc680CcFDD5Bf7EB0974218be2542DAA';
const evmTestnetMessageTransmitterV2Address =
  '0xE737e5cEBEEBa77EFE34D4aa090756590b1CE275';

const circleCctpDomainByVervetSlug = new Map<string, CircleCctpDomain>([
  [
    'ethereum',
    {
      chainSlug: 'ethereum',
      circleName: 'Ethereum',
      environment: 'MAINNET',
      domain: 0,
      supportsUsdc: true,
      supportsFastTransferAsSource: true,
      forwardingServiceSupported: true,
      tokenMessengerV2Address: evmTokenMessengerV2Address,
      messageTransmitterV2Address: evmMessageTransmitterV2Address,
    },
  ],
  [
    'ethereum-sepolia',
    {
      chainSlug: 'ethereum-sepolia',
      circleName: 'Ethereum Sepolia',
      environment: 'TESTNET',
      domain: 0,
      supportsUsdc: true,
      supportsFastTransferAsSource: true,
      forwardingServiceSupported: true,
      tokenMessengerV2Address: evmTestnetTokenMessengerV2Address,
      messageTransmitterV2Address: evmTestnetMessageTransmitterV2Address,
    },
  ],
  [
    'avalanche',
    {
      chainSlug: 'avalanche',
      circleName: 'Avalanche',
      environment: 'MAINNET',
      domain: 1,
      supportsUsdc: true,
      supportsFastTransferAsSource: false,
      forwardingServiceSupported: true,
      tokenMessengerV2Address: evmTokenMessengerV2Address,
      messageTransmitterV2Address: evmMessageTransmitterV2Address,
    },
  ],
  [
    'optimism',
    {
      chainSlug: 'optimism',
      circleName: 'OP Mainnet',
      environment: 'MAINNET',
      domain: 2,
      supportsUsdc: true,
      supportsFastTransferAsSource: true,
      forwardingServiceSupported: true,
      tokenMessengerV2Address: evmTokenMessengerV2Address,
      messageTransmitterV2Address: evmMessageTransmitterV2Address,
    },
  ],
  [
    'arbitrum',
    {
      chainSlug: 'arbitrum',
      circleName: 'Arbitrum',
      environment: 'MAINNET',
      domain: 3,
      supportsUsdc: true,
      supportsFastTransferAsSource: true,
      forwardingServiceSupported: true,
      tokenMessengerV2Address: evmTokenMessengerV2Address,
      messageTransmitterV2Address: evmMessageTransmitterV2Address,
    },
  ],
  [
    'solana',
    {
      chainSlug: 'solana',
      circleName: 'Solana',
      environment: 'MAINNET',
      domain: 5,
      supportsUsdc: true,
      supportsFastTransferAsSource: true,
      forwardingServiceSupported: true,
      tokenMessengerV2Address: null,
      messageTransmitterV2Address: null,
    },
  ],
  [
    'base',
    {
      chainSlug: 'base',
      circleName: 'Base',
      environment: 'MAINNET',
      domain: 6,
      supportsUsdc: true,
      supportsFastTransferAsSource: true,
      forwardingServiceSupported: true,
      tokenMessengerV2Address: evmTokenMessengerV2Address,
      messageTransmitterV2Address: evmMessageTransmitterV2Address,
    },
  ],
  [
    'base-sepolia',
    {
      chainSlug: 'base-sepolia',
      circleName: 'Base Sepolia',
      environment: 'TESTNET',
      domain: 6,
      supportsUsdc: true,
      supportsFastTransferAsSource: true,
      forwardingServiceSupported: true,
      tokenMessengerV2Address: evmTestnetTokenMessengerV2Address,
      messageTransmitterV2Address: evmTestnetMessageTransmitterV2Address,
    },
  ],
  [
    'polygon',
    {
      chainSlug: 'polygon',
      circleName: 'Polygon PoS',
      environment: 'MAINNET',
      domain: 7,
      supportsUsdc: true,
      supportsFastTransferAsSource: false,
      forwardingServiceSupported: true,
      tokenMessengerV2Address: evmTokenMessengerV2Address,
      messageTransmitterV2Address: evmMessageTransmitterV2Address,
    },
  ],
  [
    'unichain',
    {
      chainSlug: 'unichain',
      circleName: 'Unichain',
      environment: 'MAINNET',
      domain: 10,
      supportsUsdc: true,
      supportsFastTransferAsSource: true,
      forwardingServiceSupported: true,
      tokenMessengerV2Address: evmTokenMessengerV2Address,
      messageTransmitterV2Address: evmMessageTransmitterV2Address,
    },
  ],
  [
    'world-chain',
    {
      chainSlug: 'world-chain',
      circleName: 'World Chain',
      environment: 'MAINNET',
      domain: 14,
      supportsUsdc: true,
      supportsFastTransferAsSource: true,
      forwardingServiceSupported: true,
      tokenMessengerV2Address: evmTokenMessengerV2Address,
      messageTransmitterV2Address: evmMessageTransmitterV2Address,
    },
  ],
  [
    'arc-testnet',
    {
      chainSlug: 'arc-testnet',
      circleName: 'Arc Testnet',
      environment: 'TESTNET',
      domain: 26,
      supportsUsdc: true,
      supportsFastTransferAsSource: true,
      forwardingServiceSupported: true,
      tokenMessengerV2Address: evmTestnetTokenMessengerV2Address,
      messageTransmitterV2Address: evmTestnetMessageTransmitterV2Address,
    },
  ],
]);

export function resolveCircleCctpDomain(
  vervetChainSlug: string,
): CircleCctpDomain | null {
  return circleCctpDomainByVervetSlug.get(vervetChainSlug) ?? null;
}

export function listCircleCctpVervetChainSlugs() {
  return Array.from(circleCctpDomainByVervetSlug.keys());
}

export function listCircleCctpDomains() {
  return Array.from(circleCctpDomainByVervetSlug.values());
}
