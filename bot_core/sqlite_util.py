"""Compatibility re-export shim -> hakimi.infra.sqlite."""
from hakimi.infra.sqlite import (  # noqa: F401
    apply_standard_pragmas,
    atomic_backup,
    get_user_version,
    is_locked_error,
    open_connection,
    read_conn,
    run_write_retry,
    set_user_version,
    sqlite_ro_uri,
    wal_checkpoint_and_optimize,
    write_tx,
)
