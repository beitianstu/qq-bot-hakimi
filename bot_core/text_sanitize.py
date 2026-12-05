"""Compatibility re-export shim -> hakimi.infra.sanitize."""
from hakimi.infra.sanitize import (  # noqa: F401
    FAKE_TAG_RE,
    StageTimer,
    new_trace_id,
    neutralize_fake_tags,
    neutralize_fence_tags,
    neutralize_untrusted_delimiters,
    neutralize_v2_delimiters,
    redact_sensitive_text,
    sanitize_error_text,
    sanitize_untrusted_text,
)
