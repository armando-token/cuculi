import { BrowserFixtureBridge } from "./bridge.browser.js";
import {
  createUuidLike,
  isLoopbackEndpoint,
  normalizeEndpointUrl,
  parseStudioErrorPayload,
  sanitizeStudioUiPrefs,
  type StudioBridge,
} from "./bridge.shared.js";
import { TauriStudioBridge } from "./bridge.tauri.js";

export {
  createUuidLike,
  isLoopbackEndpoint,
  normalizeEndpointUrl,
  parseStudioErrorPayload,
  sanitizeStudioUiPrefs,
};
export type { StudioBridge };

export function createStudioBridge(): StudioBridge {
  if (
    typeof __STUDIO_ADAPTER_MODE__ !== "undefined" &&
    __STUDIO_ADAPTER_MODE__ === "browser-fixture"
  ) {
    return new BrowserFixtureBridge();
  }
  return new TauriStudioBridge();
}
