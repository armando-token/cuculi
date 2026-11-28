import type { DesktopHostV1 } from "../sdk/desktop-host.d.ts";
import type { AppSpecV1 } from "../sdk/app-spec.d.ts";

export interface MountedApp {
  refresh(): Promise<void>;
  getSpec(): AppSpecV1;
}

export declare function mountExportedApp(
  host: DesktopHostV1,
  spec: AppSpecV1,
  rootElement: HTMLElement | null,
): Promise<MountedApp>;
