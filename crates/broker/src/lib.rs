#![forbid(unsafe_code)]

/// Broker crate placeholder for Milestone M2 (caller binding, grant epochs, pickers, Keychain, redaction).
pub const CRATE_NAME: &str = "antropic-broker";

pub fn milestone_status() -> &'static str {
    "M2-planned"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn broker_stub_reports_planned_status() {
        assert_eq!(CRATE_NAME, "antropic-broker");
        assert_eq!(milestone_status(), "M2-planned");
    }
}
