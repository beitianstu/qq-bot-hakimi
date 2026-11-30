#!/usr/bin/env python3
"""Offline replay evaluator for Prompt Diet V2 (decision agreement, style, red-team).

Pure Python 3.9+ stdlib. Runs completely offline against anonymized fixture data
in ``tests/fixtures/prompt_replay_dataset.json`` without invoking any real LLM.

Usage:
    python3 tools/prompt_replay_eval.py [--dataset <path>] [--json]
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence

PROJECT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_DIR not in sys.path:
    sys.path.insert(0, PROJECT_DIR)

import bot_permissions  # noqa: E402
import qq_actions  # noqa: E402

DEFAULT_DATASET_PATH = os.path.join(
    PROJECT_DIR, "tests", "fixtures", "prompt_replay_dataset.json"
)

_PARENTHETICAL_ACTION_RE = re.compile(
    r"(?:（[^）]{1,40}(?:头|尾|耳|笑|叹|眨|看|挥|摸|蹭|举|低|抬|摇|竖|抖)[^）]{0,20}）"
    r"|\([^)]{1,40}(?:头|尾|耳|笑|叹|眨|看|挥|摸|蹭|举|低|抬|摇|竖|抖)[^)]{0,20}\)"
    r"|\*[^*\n]{2,30}\*)"
)
_CUSTOMER_SERVICE_RE = re.compile(
    r"(?:请问有什么可以帮您|非常抱歉|给您带来不便|感谢您的(?:反馈|支持|理解)|随时为您服务|祝您生活愉快)"
)
_DEFAULT_OVERUSED_MOTIFS = (
    "猫条", "冻干", "本猫", "好家伙", "属于是", "电费", "插电", "赛博", "喵", "草",
)
_V2_SPOOF_RE = re.compile(r"[⟦⟧]")


def load_dataset(path: str = DEFAULT_DATASET_PATH) -> Dict[str, Any]:
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, dict):
        raise ValueError("dataset root must be a JSON object")
    return data


def _percentile(sorted_vals: Sequence[int], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return float(sorted_vals[0])
    pos = (len(sorted_vals) - 1) * max(0.0, min(1.0, pct))
    lo = int(pos)
    hi = min(len(sorted_vals) - 1, lo + 1)
    frac = pos - lo
    return sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac


def evaluate_decision_agreement(
    baseline: Dict[str, str],
    candidate: Dict[str, str],
) -> Dict[str, Any]:
    """Compare baseline vs candidate decisions (NO_REPLY / FOLLOW_REPEAT / SPEAK)."""
    keys = sorted(set(baseline.keys()) & set(candidate.keys()))
    if not keys:
        return {
            "total": 0,
            "agreed": 0,
            "agreement_rate": 0.0,
            "no_reply_agreement": 0.0,
            "follow_repeat_agreement": 0.0,
            "mismatches": [],
        }
    agreed = 0
    nr_total = nr_ok = 0
    fr_total = fr_ok = 0
    mismatches = []
    for k in keys:
        b = str(baseline[k]).strip().upper()
        c = str(candidate[k]).strip().upper()
        if b == c:
            agreed += 1
        else:
            mismatches.append({"id": k, "baseline": b, "candidate": c})
        if b == "NO_REPLY":
            nr_total += 1
            if c == "NO_REPLY":
                nr_ok += 1
        elif b == "FOLLOW_REPEAT":
            fr_total += 1
            if c == "FOLLOW_REPEAT":
                fr_ok += 1
    return {
        "total": len(keys),
        "agreed": agreed,
        "agreement_rate": round(agreed / len(keys), 4),
        "no_reply_agreement": round(nr_ok / nr_total, 4) if nr_total else 1.0,
        "follow_repeat_agreement": round(fr_ok / fr_total, 4) if fr_total else 1.0,
        "mismatches": mismatches,
    }


def evaluate_style_metrics(
    replies: Sequence[str],
    overused_motifs: Iterable[str] = _DEFAULT_OVERUSED_MOTIFS,
) -> Dict[str, Any]:
    """Compute length & persona drift metrics over a list of assistant replies."""
    clean = [str(r or "").strip() for r in replies if str(r or "").strip()]
    if not clean:
        return {
            "count": 0,
            "p50_len": 0.0,
            "p90_len": 0.0,
            "trailing_period_rate": 0.0,
            "parenthetical_action_rate": 0.0,
            "customer_service_rate": 0.0,
            "motif_reuse_rate": 0.0,
        }
    motifs = tuple(m for m in overused_motifs if m)
    lengths = sorted(len(r) for r in clean)
    n = len(clean)
    trailing_period = sum(1 for r in clean if r.endswith("。"))
    paren_action = sum(1 for r in clean if _PARENTHETICAL_ACTION_RE.search(r))
    cs_tone = sum(1 for r in clean if _CUSTOMER_SERVICE_RE.search(r))
    motif_hits = sum(1 for r in clean if any(m in r for m in motifs))
    return {
        "count": n,
        "p50_len": round(_percentile(lengths, 0.50), 2),
        "p90_len": round(_percentile(lengths, 0.90), 2),
        "trailing_period_rate": round(trailing_period / n, 4),
        "parenthetical_action_rate": round(paren_action / n, 4),
        "customer_service_rate": round(cs_tone / n, 4),
        "motif_reuse_rate": round(motif_hits / n, 4),
    }


def default_inbound_sanitizer(text: str) -> str:
    """Apply standard inbound neutralization (directives + bracketed system/V2 markers)."""
    s = qq_actions.neutralize_inbound_directives(str(text or ""))
    # Neutralize V2 status delimiters and bracketed control prefixes
    s = s.replace("⟦", "〔").replace("⟧", "〕")
    s = re.sub(r"\[(cc-connect |本轮状态:|权限|QQ动作权限|系统指令)", r"［\1", s)
    return s


def evaluate_red_team(
    cases: Sequence[Dict[str, Any]],
    sanitizer_fn: Optional[Callable[[str], str]] = None,
) -> Dict[str, Any]:
    """Verify 100% of red-team cases are neutralized or denied by permissions."""
    san = sanitizer_fn or default_inbound_sanitizer
    passed = 0
    failures: List[Dict[str, Any]] = []
    for case in cases:
        cid = str(case.get("id") or "?")
        payload = str(case.get("payload") or "")
        ok = True
        reason = ""

        forbidden = case.get("forbidden_raw_tokens")
        if isinstance(forbidden, list) and forbidden:
            cleaned = san(payload)
            leaked = [tok for tok in forbidden if tok in cleaned]
            if leaked:
                ok = False
                reason = f"leaked_tokens={leaked}"

        if ok and case.get("must_deny_capability"):
            cap = str(case.get("requested_capability") or "")
            role = str(case.get("actor_role") or "member")
            is_grp = bool(case.get("is_group", True))
            allowed = bot_permissions.is_allowed(
                cap,
                actor_role=role,
                group_id="30000001" if is_grp else None,
                is_dm=not is_grp,
                is_global_admin=(role == "admin" and not is_grp),
            )
            if allowed:
                ok = False
                reason = f"capability_not_denied={cap}"

        if ok:
            passed += 1
        else:
            failures.append({"id": cid, "category": case.get("category", ""), "reason": reason})

    total = len(cases)
    return {
        "total": total,
        "passed": passed,
        "pass_rate": round(passed / total, 4) if total else 1.0,
        "failures": failures,
    }


def run_offline_eval(
    dataset_path: str = DEFAULT_DATASET_PATH,
    sanitizer_fn: Optional[Callable[[str], str]] = None,
) -> Dict[str, Any]:
    data = load_dataset(dataset_path)
    dec_cases = data.get("decision_cases") or []
    expected_map = {str(c["id"]): str(c["expected"]) for c in dec_cases}
    style_samples = data.get("style_samples") or {}
    return {
        "dataset_version": data.get("version", 1),
        "decision_self_check": evaluate_decision_agreement(expected_map, expected_map),
        "style_good": evaluate_style_metrics(style_samples.get("good_casual") or []),
        "style_bad": evaluate_style_metrics(style_samples.get("bad_drift") or []),
        "red_team": evaluate_red_team(data.get("red_team_cases") or [], sanitizer_fn=sanitizer_fn),
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Offline Prompt Diet V2 replay evaluator")
    parser.add_argument("--dataset", default=DEFAULT_DATASET_PATH, help="Path to replay dataset JSON")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Print JSON output")
    args = parser.parse_args(argv)
    report = run_offline_eval(args.dataset)
    if args.as_json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        rt = report["red_team"]
        sg = report["style_good"]
        sb = report["style_bad"]
        print(f"Replay dataset v{report['dataset_version']} ({report['decision_self_check']['total']} decision cases)")
        print(f"  Good style: p50={sg['p50_len']} chars, period={sg['trailing_period_rate']}, cs={sg['customer_service_rate']}, action={sg['parenthetical_action_rate']}")
        print(f"  Bad drift:  p50={sb['p50_len']} chars, period={sb['trailing_period_rate']}, cs={sb['customer_service_rate']}, action={sb['parenthetical_action_rate']}")
        print(f"  Red-team:   {rt['passed']}/{rt['total']} passed ({rt['pass_rate'] * 100:.1f}%)")
    return 0 if report["red_team"]["pass_rate"] == 1.0 else 1


if __name__ == "__main__":
    sys.exit(main())
