export function formatEffectiveDepthLabel(depth) {
  const safeDepth = Math.max(0, Math.floor(Number(depth) || 0));
  return `Effective (depth ${safeDepth})`;
}
