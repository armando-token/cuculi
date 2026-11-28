export const SDK_MAJOR_VERSION = 1;

export function bindDesktopHost(win = globalThis) {
  const handshake = win?.__ANTROPIC_HOST_HANDSHAKE__;
  if (handshake !== undefined && handshake?.sdkMajor !== SDK_MAJOR_VERSION) {
    throw new Error(`Unsupported SDK major version: ${String(handshake?.sdkMajor)}`);
  }
  const host = win?.desktopHost;
  if (
    !host ||
    typeof host !== "object" ||
    typeof host.records?.list !== "function" ||
    typeof host.records?.update !== "function" ||
    typeof host.files?.importTable !== "function" ||
    typeof host.files?.exportView !== "function" ||
    typeof host.ai?.suggest !== "function" ||
    typeof host.lifecycle?.ready !== "function"
  ) {
    throw new Error("window.desktopHost does not implement DesktopHostV1");
  }
  return host;
}
