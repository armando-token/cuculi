"""Independent qualification observers and Megaplan §10 evidence schema/validator."""

from __future__ import annotations

import importlib
from typing import Any

_EXPORTS = {
    "ALLOWED_DISPOSITIONS": ".evidence_schema",
    "ALLOWED_LANES": ".evidence_schema",
    "REQUIRED_EVIDENCE_FIELDS": ".evidence_schema",
    "build_case_evidence": ".evidence_schema",
    "validate_case_evidence": ".evidence_schema",
    "analyze_network_logs": ".network_observer",
    "scan_for_secrets_and_canaries": ".network_observer",
    "canonicalize_jcs": ".registry_observer",
    "inspect_install": ".registry_observer",
    "verify_active_package_tree": ".registry_observer",
    "verify_deskpkg_archive": ".registry_observer",
    "verify_launcher_bundle": ".registry_observer",
    "compare_snapshots": ".sqlite_wal_observer",
    "compute_records_content_digest": ".sqlite_wal_observer",
    "inspect_app_db": ".sqlite_wal_observer",
    "inspect_registry_db": ".sqlite_wal_observer",
    "open_readonly_wal": ".sqlite_wal_observer",
}

__all__ = sorted(_EXPORTS.keys())


def __getattr__(name: str) -> Any:
    mod_name = _EXPORTS.get(name)
    if mod_name is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    mod = importlib.import_module(mod_name, __name__)
    return getattr(mod, name)
