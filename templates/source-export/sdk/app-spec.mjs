export function validateAppSpec(spec) {
  if (!spec || typeof spec !== "object" || Array.isArray(spec)) {
    throw new Error("AppSpec must be a plain object");
  }
  if (spec.specVersion !== 1) {
    throw new Error(`Unsupported specVersion: ${String(spec.specVersion)}`);
  }
  if (spec.archetype !== "review-table") {
    throw new Error(`Unsupported archetype: ${String(spec.archetype)}`);
  }
  if (spec.entity !== "records") {
    throw new Error(`Unsupported entity: ${String(spec.entity)}`);
  }
  if (!Array.isArray(spec.fields) || spec.fields.length === 0) {
    throw new Error("AppSpec.fields must be non-empty array");
  }
  if (!Array.isArray(spec.views) || spec.views.length === 0) {
    throw new Error("AppSpec.views must be non-empty array");
  }
  if (!Array.isArray(spec.actions)) {
    throw new Error("AppSpec.actions must be array");
  }
  const fieldIds = new Set(spec.fields.map((f) => f?.id));
  for (const view of spec.views) {
    if (!view || view.component !== "ReviewTable" || !Array.isArray(view.columns) || view.columns.length === 0) {
      throw new Error("Invalid ReviewTable view");
    }
    for (const col of view.columns) {
      if (!fieldIds.has(col)) {
        throw new Error(`View column '${String(col)}' references unknown field`);
      }
    }
  }
  return spec;
}
