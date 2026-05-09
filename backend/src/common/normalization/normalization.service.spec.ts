import { BadRequestException } from '@nestjs/common';
import { ChainFamily } from '@prisma/client';
import { NormalizationService } from './normalization.service';

describe('NormalizationService', () => {
  const service = new NormalizationService();

  it('normalizes EVM addresses to lowercase', () => {
    expect(
      service.normalizeAddress(
        'ethereum',
        '0x8ba1f109551bD432803012645Ac136ddd64DBA72',
      ),
    ).toBe('0x8ba1f109551bd432803012645ac136ddd64dba72');
  });

  it('rejects invalid tron addresses', () => {
    expect(() =>
      service.normalizeAddress('tron', 'not-a-tron-address'),
    ).toThrow(BadRequestException);
  });

  it('detects solana family from chain slug', () => {
    expect(service.detectChainFamily('solana')).toBe(ChainFamily.SOLANA);
  });

  it('normalizes base mainnet aliases to the canonical base slug', () => {
    expect(service.normalizeChain('Base Mainnet')).toBe('base');
  });

  it('normalizes bnb smart chain aliases to the canonical slug', () => {
    expect(service.normalizeChain('bsc')).toBe('bnb-smart-chain');
  });

  it('detects bnb smart chain as an EVM family network', () => {
    expect(service.detectChainFamily('bnb-smart-chain')).toBe(ChainFamily.EVM);
  });

  it('normalizes expanded EVM chain aliases to canonical slugs', () => {
    expect(service.normalizeChain('Arbitrum One')).toBe('arbitrum');
    expect(service.normalizeChain('OP Mainnet')).toBe('optimism');
    expect(service.normalizeChain('Polygon PoS')).toBe('polygon');
    expect(service.normalizeChain('Avalanche C-Chain')).toBe('avalanche');
    expect(service.normalizeChain('World Chain')).toBe('world-chain');
    expect(service.normalizeChain('Arc')).toBe('arc-testnet');
    expect(service.normalizeChain('Base Sepolia')).toBe('base-sepolia');
    expect(service.normalizeChain('Ethereum Sepolia')).toBe('ethereum-sepolia');
  });

  it('normalizes tron aliases to the canonical slug', () => {
    expect(service.normalizeChain('Tron Mainnet')).toBe('tron');
    expect(service.normalizeChain('TRC20')).toBe('tron');
  });

  it('normalizes non-EVM chain aliases to canonical slugs', () => {
    expect(service.normalizeChain('Bitcoin Mainnet')).toBe('bitcoin');
    expect(service.normalizeChain('BTC')).toBe('bitcoin');
    expect(service.normalizeChain('TON Mainnet')).toBe('ton');
    expect(service.normalizeChain('The Open Network')).toBe('ton');
    expect(service.normalizeChain('Algorand Mainnet')).toBe('algorand');
    expect(service.normalizeChain('Sui Mainnet')).toBe('sui');
    expect(service.normalizeChain('Hedera Hashgraph')).toBe('hedera');
  });

  it('detects expanded EVM networks as EVM family networks', () => {
    expect(service.detectChainFamily('arbitrum')).toBe(ChainFamily.EVM);
    expect(service.detectChainFamily('optimism')).toBe(ChainFamily.EVM);
    expect(service.detectChainFamily('polygon')).toBe(ChainFamily.EVM);
    expect(service.detectChainFamily('avalanche')).toBe(ChainFamily.EVM);
    expect(service.detectChainFamily('unichain')).toBe(ChainFamily.EVM);
    expect(service.detectChainFamily('world-chain')).toBe(ChainFamily.EVM);
    expect(service.detectChainFamily('arc')).toBe(ChainFamily.EVM);
    expect(service.detectChainFamily('base-sepolia')).toBe(ChainFamily.EVM);
    expect(service.detectChainFamily('ethereum-sepolia')).toBe(ChainFamily.EVM);
  });

  it('keeps non-EVM networks in the generic chain family', () => {
    expect(service.detectChainFamily('bitcoin')).toBe(ChainFamily.OTHER);
    expect(service.detectChainFamily('ton')).toBe(ChainFamily.OTHER);
    expect(service.detectChainFamily('algorand')).toBe(ChainFamily.OTHER);
    expect(service.detectChainFamily('sui')).toBe(ChainFamily.OTHER);
    expect(service.detectChainFamily('hedera')).toBe(ChainFamily.OTHER);
  });

  it('flags lookalike addresses when prefix and suffix match', () => {
    expect(
      service.addressLooksLikeReference(
        '0x8ba1f109551bd432803012645ac136ddd64dba72',
        '0x8ba1f109551bd432803012645ac136ddd64cba72',
      ),
    ).toBe(true);
  });

  it('does not flag an exact address match as a lookalike', () => {
    expect(
      service.addressLooksLikeReference(
        '0x8ba1f109551bd432803012645ac136ddd64dba72',
        '0x8ba1f109551bd432803012645ac136ddd64dba72',
      ),
    ).toBe(false);
  });

  it('requires both a shared prefix and suffix for lookalike detection', () => {
    expect(
      service.addressLooksLikeReference(
        '0x8ba1f109551bd432803012645ac136ddd64dba72',
        '0x1cc1f109551bd432803012645ac136ddd64dba72',
      ),
    ).toBe(false);
  });
});
