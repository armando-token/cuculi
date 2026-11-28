import type { StudioCommandErrorDto, StudioErrorCategory } from "./types.js";

export type OpSlot =
  | "bootstrap"
  | "keychain"
  | "probe"
  | "privacy"
  | "generate"
  | "evaluate"
  | "install"
  | "open"
  | "records"
  | "update"
  | "rollback"
  | "restore"
  | "pin"
  | "launcher"
  | "uninstall"
  | "export"
  | "aiSuggest";

export type PendingOpState = {
  operationId: string;
  cancelable: boolean;
};

export function formatStudioCategoryBanner(
  category: StudioErrorCategory | undefined,
  message: string,
): string {
  if (!category) return message;
  const prefix = `[${category}] `;
  return message.startsWith(prefix) ? message : `${prefix}${message}`;
}

export function formatStudioErrorDtoBanner(err: StudioCommandErrorDto): string {
  return formatStudioCategoryBanner(err.category, err.message);
}

export class AsyncGuardTracker {
  private readonly inFlight = new Set<OpSlot>();
  private readonly slotSeq = new Map<OpSlot, number>();
  private readonly canceledOps = new Set<string>();
  draftEpoch = 0;
  installEpoch = 0;

  tryAcquire(slot: OpSlot): number | null {
    if (this.inFlight.has(slot)) {
      return null;
    }
    this.inFlight.add(slot);
    const nextSeq = (this.slotSeq.get(slot) ?? 0) + 1;
    this.slotSeq.set(slot, nextSeq);
    return nextSeq;
  }

  release(slot: OpSlot): void {
    this.inFlight.delete(slot);
  }

  isInFlight(slot: OpSlot): boolean {
    return this.inFlight.has(slot);
  }

  bumpDraftEpoch(): number {
    this.draftEpoch += 1;
    return this.draftEpoch;
  }

  bumpInstallEpoch(): number {
    this.installEpoch += 1;
    return this.installEpoch;
  }

  markCanceled(operationId: string): void {
    this.canceledOps.add(operationId);
  }

  isCanceled(operationId: string): boolean {
    return this.canceledOps.has(operationId);
  }

  isStale(opts: {
    slot: OpSlot;
    startSeq: number;
    operationId?: string;
    startDraftEpoch?: number;
    startInstallEpoch?: number;
  }): boolean {
    if (opts.operationId && this.canceledOps.has(opts.operationId)) {
      return true;
    }
    if ((this.slotSeq.get(opts.slot) ?? 0) !== opts.startSeq) {
      return true;
    }
    if (opts.startDraftEpoch !== undefined && opts.startDraftEpoch !== this.draftEpoch) {
      return true;
    }
    if (
      opts.startInstallEpoch !== undefined &&
      opts.startInstallEpoch !== this.installEpoch
    ) {
      return true;
    }
    return false;
  }
}
