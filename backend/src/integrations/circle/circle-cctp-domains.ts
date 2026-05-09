export interface CircleCctpDomain {
  chainSlug: string;
  circleName: string;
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

const circleCctpDomainByVervetSlug = new Map<string, CircleCctpDomain>([
  [
    'ethereum',
    {
      chainSlug: 'ethereum',
      circleName: 'Ethereum',
      domain: 0,
      supportsUsdc: true,
      supportsFastTransferAsSource: true,
      forwardingServiceSupported: true,
      tokenMessengerV2Address: evmTokenMessengerV2Address,
      messageTransmitterV2Address: evmMessageTransmitterV2Address,
    },
  ],
  [
    'avalanche',
    {
      chainSlug: 'avalanche',
      circleName: 'Avalanche',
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
      domain: 6,
      supportsUsdc: true,
      supportsFastTransferAsSource: true,
      forwardingServiceSupported: true,
      tokenMessengerV2Address: evmTokenMessengerV2Address,
      messageTransmitterV2Address: evmMessageTransmitterV2Address,
    },
  ],
  [
    'polygon',
    {
      chainSlug: 'polygon',
      circleName: 'Polygon PoS',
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
      domain: 14,
      supportsUsdc: true,
      supportsFastTransferAsSource: true,
      forwardingServiceSupported: true,
      tokenMessengerV2Address: evmTokenMessengerV2Address,
      messageTransmitterV2Address: evmMessageTransmitterV2Address,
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
