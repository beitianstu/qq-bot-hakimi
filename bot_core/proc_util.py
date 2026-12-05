"""Compatibility re-export shim -> hakimi.infra.proc."""
import os  # noqa: F401
import subprocess  # noqa: F401

from hakimi.infra.proc import (  # noqa: F401
    _windows_no_window_flags,
    get_process_rss_mb,
    isolated_popen_kwargs,
    kill_process_tree,
    posix_ps_env,
    run_powershell_utf8,
    safe_close_pipe,
    wrap_windows_batch_cmd,
)
