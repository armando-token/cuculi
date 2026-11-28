#![forbid(unsafe_code)]

/// Storage crate placeholder for Milestone M2 (SQLite WAL, registry, CSV, CAS/dedupe).
pub const CRATE_NAME: &str = "antropic-storage";

pub fn milestone_status() -> &'static str {
    "M2-planned"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn storage_stub_reports_planned_status() {
        assert_eq!(CRATE_NAME, "antropic-storage");
        assert_eq!(milestone_status(), "M2-planned");
    }
}
