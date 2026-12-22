"""Scanner package (read-only import and local Trivy adapter)."""

from trivyscan.scanner.estimator import (
    ScanTimeEstimate,
    estimate_scan_duration,
    is_trivy_db_cached,
)
from trivyscan.scanner.importer import (
    ImportErrorDetail,
    ImportResult,
    import_trivy_bytes,
    import_trivy_file,
)
from trivyscan.scanner.runner import (
    LocalScanRequest,
    ScanBlockedError,
    ScanCancelledError,
    ScanExecutionError,
    classify_trivy_log_phase,
    execute_local_scan,
    execute_local_scan_async,
    prepare_local_scan,
    validate_local_target,
)

__all__ = [
    "ImportErrorDetail",
    "ImportResult",
    "LocalScanRequest",
    "ScanBlockedError",
    "ScanCancelledError",
    "ScanExecutionError",
    "ScanTimeEstimate",
    "classify_trivy_log_phase",
    "estimate_scan_duration",
    "execute_local_scan",
    "execute_local_scan_async",
    "import_trivy_bytes",
    "import_trivy_file",
    "is_trivy_db_cached",
    "prepare_local_scan",
    "validate_local_target",
]
