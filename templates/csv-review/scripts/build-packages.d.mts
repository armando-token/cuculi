export function buildDeterministicPngIcon(width?: number, height?: number): Buffer;
export function deriveTemplateSigningKeyHex(): string;
export function buildTemplatePackages(): Array<{
  version: string;
  outPkg: string;
  pack: Record<string, unknown>;
  verify: Record<string, unknown>;
}>;
