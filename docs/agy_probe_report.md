# Antigravity CLI (`antigravity-1.5.14`) P1–P9 Multi-Session & Vision Probe Report

- **Date**: 2026-12-05
- **Binary**: `~/.gemini-hajimi/bin/agy-pinned` (`antigravity-1.5.14`)
- **Environment**: Isolated `/tmp/agy-probe-home` (zero mutation to `~/.gemini-hajimi`)
- **Agent**: `hajimi-worker-notools` (`excludeDefaultComponents: true`, `tools: []`)

## Results

| Probe | Description | Result | Observed Evidence |
|---|---|---|---|
| **P1** | Multi-session creation in single process (`session/new` × 2) | **PASS** | Distinct session IDs returned cleanly |
| **P2** | Context isolation across sessions | **PASS** | `ALPHA_771` and `BETA_882` zero cross-bleed on follow-up turn |
| **P3** | Concurrent `session/prompt` over shared stdio | **PASS** | Interleaved `session/update` routed strictly by `sessionId` |
| **P4** | `session/close` + disk persistence | **PASS** | `session/close` OK; `conversations/<sid>.db` remains on disk → explicit 4-artifact GC required |
| **P5** | `session/load` replay behavior | **PASS** | Replayed `2` `agent_message_chunk` notifications → `loading_sids` mute required |
| **P6** | Config order (`model` before `thought_level`) | **PASS** | Both `session/set_config_option` RPCs succeeded |
| **P7** | Neutral `hajimi-worker-notools` agent | **PASS** | Followed JSON, vision, and plain-text prompts with zero tool calls |
| **P8** | Memory RSS footprint | **PASS** | Start `124.4 MB` → after 4 sessions incl. vision `229.5 MB` (delta `+105.1 MB`) |
| **P9** | Mixed text → inline PNG vision → plain text sequential reuse | **PASS** | Vision replied `"红色"`, subsequent text replied `"OK"`, RSS delta `+18.3 MB` |

## Locked Pool Strategy
1. **`chat_pool`**: Multi-session reuse up to `K=5` group sessions per `agy acp --agent hajimi-chat` process (10 active groups ≈ 2 processes).
2. **`admin_dm_pool`**: Physically isolated `agy acp` process (`cwd=workspace`).
3. **`worker_pool`**: 1–2 warm `hajimi-worker-notools` processes, explicit `session/close` + 4-artifact disk cleanup after every job, graceful rotation at 50 jobs or RSS > 450 MB.
