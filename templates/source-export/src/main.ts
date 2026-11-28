import type { DesktopHostV1 } from "../sdk/desktop-host.d.ts";
import type { AppSpecV1 } from "../sdk/app-spec.d.ts";
import type { MountedApp } from "./app.d.ts";

export const APP_ENTRYPOINT = "./app.mjs" as const;

export async function bootstrapExportedApp(
  host: DesktopHostV1,
  spec: AppSpecV1,
  rootElement: HTMLElement | null,
  mountFn: (
    h: DesktopHostV1,
    s: AppSpecV1,
    el: HTMLElement | null,
  ) => Promise<MountedApp>,
): Promise<MountedApp> {
  return mountFn(host, spec, rootElement);
}
