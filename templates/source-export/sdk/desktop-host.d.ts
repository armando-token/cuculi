export type Status = "new" | "approved" | "hold";

export type Row = {
  id: string;
  category: string;
  amountMinor: string;
  currency: string;
  status: Status;
  note: string;
  revision: number;
};

export type Page = {
  rows: Row[];
  next?: string;
  filteredTotalMinor: string;
  filteredTotalsByCurrency?: Record<string, string>;
};

export type ReviewPatch = {
  status?: Status;
  note?: string;
};

export type RecordsListQuery = {
  category?: string;
  cursor?: string;
  limit: number;
};

export type RecordsUpdateQuery = {
  id: string;
  expectedRevision: number;
  patch: ReviewPatch;
  operationId: string;
};

export type FilesImportTableResult = {
  batchId: string;
  rows: number;
  canceled?: boolean;
};

export type FilesExportViewQuery = {
  category?: string;
};

export type FilesExportViewResult = {
  written: number;
  canceled?: boolean;
};

export type AiSuggestQuery = {
  purpose: "review-anomaly";
  rowIds: string[];
};

export type AiSuggestResult = {
  suggestion: string;
  route: "local" | "cloud";
  receiptId: string;
};

export interface DesktopHostV1 {
  records: {
    list(q: RecordsListQuery): Promise<Page>;
    update(q: RecordsUpdateQuery): Promise<Row>;
  };
  files: {
    importTable(): Promise<FilesImportTableResult>;
    exportView(q: FilesExportViewQuery): Promise<FilesExportViewResult>;
  };
  ai: {
    suggest(q: AiSuggestQuery): Promise<AiSuggestResult>;
  };
  lifecycle: {
    ready(): Promise<void>;
  };
}

export declare function bindDesktopHost(win?: unknown): DesktopHostV1;
