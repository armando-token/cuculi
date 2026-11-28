#![forbid(unsafe_code)]

/// Installer crate placeholder for Milestone M4 (7-state installer, watchdog, rollback, pins, 3-way export).
pub const CRATE_NAME: &str = "antropic-installer";

pub fn milestone_status() -> &'static str {
    "M4-planned"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn installer_stub_reports_planned_status() {
        assert_eq!(CRATE_NAME, "antropic-installer");
        assert_eq!(milestone_status(), "M4-planned");
    }
}
