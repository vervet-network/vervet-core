const circleAppKitChainByVervetSlug = new Map<string, string>([
  ['arbitrum', 'Arbitrum'],
  ['avalanche', 'Avalanche'],
  ['base', 'Base'],
  ['ethereum', 'Ethereum'],
  ['optimism', 'Optimism'],
  ['polygon', 'Polygon'],
  ['solana', 'Solana'],
  ['unichain', 'Unichain'],
  ['world-chain', 'World_Chain'],
]);

export function resolveCircleAppKitChain(
  vervetChainSlug: string,
): string | null {
  return circleAppKitChainByVervetSlug.get(vervetChainSlug) ?? null;
}

export function listCircleAppKitVervetChainSlugs() {
  return Array.from(circleAppKitChainByVervetSlug.keys());
}
