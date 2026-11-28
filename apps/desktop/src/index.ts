export const DESKTOP_HOST_PACKAGE = "@antropic/desktop" as const;
export const DESKTOP_SDK_MAJOR = 1 as const;
export const DESKTOP_WINDOW_ROLES = ["studio", "guest", "preview"] as const;

export type DesktopWindowRole = (typeof DESKTOP_WINDOW_ROLES)[number];
