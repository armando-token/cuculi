#![forbid(unsafe_code)]

/// Model router crate placeholder for Milestone M5 (providers, AppSpec compiler, patch engine, budgets, privacy receipts).
pub const CRATE_NAME: &str = "antropic-model-router";

pub fn milestone_status() -> &'static str {
    "M5-planned"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn model_router_stub_reports_planned_status() {
        assert_eq!(CRATE_NAME, "antropic-model-router");
        assert_eq!(milestone_status(), "M5-planned");
    }
}
