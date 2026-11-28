#![forbid(unsafe_code)]

/// Shared desktop host placeholder for Milestone M3 (@antropic/desktop Tauri v2 runtime).
pub const HOST_NAME: &str = "antropic-desktop";

pub fn sdk_major_supported() -> u32 {
    1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn desktop_host_placeholder_supports_sdk_v1() {
        assert_eq!(HOST_NAME, "antropic-desktop");
        assert_eq!(sdk_major_supported(), 1);
    }
}
