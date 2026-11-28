export type AppSpecV1 = {
  specVersion: 1;
  archetype: "review-table";
  entity: "records";
  fields: Array<{
    id: string;
    type: "text" | "money" | "enum";
    currency?: string;
    scale?: number;
    values?: string[];
    editable?: boolean;
  }>;
  views: Array<{
    id: string;
    component: "ReviewTable";
    columns: string[];
    filter?: { field: string; operator: "equals"; optional: boolean };
    footer?: { aggregate: "sum"; field: string; scope: "filtered" | "all" };
  }>;
  actions: Array<{
    id: string;
    kind: "update" | "ai.suggest";
    purpose?: "review-anomaly";
    fields: string[];
  }>;
};

export declare function validateAppSpec(spec: unknown): AppSpecV1;
