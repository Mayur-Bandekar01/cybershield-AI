"""Predictive threat identification: a kill-chain Markov model learned from observed attacker behaviour.

Each source IP's incidents form a sequence of attack categories (Reconnaissance -> Exploits -> Backdoor ...).
Transition counts are learned from the shared incidents DB and blended with a MITRE ATT&CK prior, so the
model predicts sensibly on day one and adapts as real campaigns are observed. Because the DB is the single
source of truth, the dashboard and the monitoring daemon learn from each other's incidents.
"""
import ipaddress
import time
from collections import Counter, defaultdict, deque
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

from src.config import MITRE_MAP

CATEGORIES = list(MITRE_MAP)
PRIOR_STRENGTH = 6.0          # pseudo-observations the MITRE prior is worth per source category
RATE_WINDOW_SECONDS = 600     # activity window used to estimate how many more events an IP will send
MAX_LOOKAHEAD_EVENTS = 5


def _stage(cat: str) -> int:
    return MITRE_MAP.get(cat, MITRE_MAP["Zero-Day Anomaly"])["stage"]


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _ts(value: str) -> float:
    try:
        return datetime.fromisoformat(value).timestamp()
    except (TypeError, ValueError):
        return time.time()


def build_mitre_prior() -> Dict[str, Dict[str, float]]:
    """P0(next | current) from the MITRE map: named follow-ons, the next kill-chain stage, and repeats."""
    prior = {}
    for cur, info in MITRE_MAP.items():
        weights = {}
        for nxt, nxt_info in MITRE_MAP.items():
            w = 0.2
            if nxt == cur:
                w += 2.0
            if nxt != "Normal" and nxt in info["next_likely"]:
                w += 5.0
            if nxt_info["stage"] == info["stage"] + 1:
                w += 1.5
            if nxt == "Normal":
                w += 8.0 if cur == "Normal" else 1.0
            weights[nxt] = w
        total = sum(weights.values())
        prior[cur] = {k: v / total for k, v in weights.items()}
    return prior


def static_mitre_guess(cur: str) -> Optional[str]:
    """Baseline for the backtest: the first category named in the MITRE map's next_likely text."""
    text = MITRE_MAP.get(cur, {}).get("next_likely", "")
    hits = [(text.find(c), c) for c in CATEGORIES if c != "Normal" and c in text]
    return min(hits)[1] if hits else None


class KillChainPredictor:
    def __init__(self, db=None):
        self.db = db
        self.prior = build_mitre_prior()
        self.counts: Dict[str, Counter] = defaultdict(Counter)
        self.last_cat: Dict[str, str] = {}
        self.ip_times: Dict[str, deque] = defaultdict(lambda: deque(maxlen=50))
        self.last_rowid = 0
        self.global_ewma = 0.15

    # ---- learning -------------------------------------------------------------------------------
    def observe(self, ip: str, cat: str, ts: float):
        if not _is_ip(ip) or cat not in MITRE_MAP:
            return
        prev = self.last_cat.get(ip)
        if prev is not None:
            self.counts[prev][cat] += 1
        self.last_cat[ip] = cat
        self.ip_times[ip].append(ts)

    def sync(self):
        """Pull incidents logged since the last sync (by any process) into the transition counts."""
        if self.db is None:
            return
        for row in self.db.get_incident_events_since(self.last_rowid):
            self.observe(row["src_ip"], row["predicted_category"], _ts(row["timestamp"]))
            self.last_rowid = row["rowid"]

    # ---- inference ------------------------------------------------------------------------------
    def distribution(self, cat: str) -> Tuple[Dict[str, float], int]:
        p0 = self.prior.get(cat, self.prior["Zero-Day Anomaly"])
        seen = self.counts.get(cat, Counter())
        n = sum(seen.values())
        return {k: (PRIOR_STRENGTH * p0[k] + seen.get(k, 0)) / (PRIOR_STRENGTH + n) for k in CATEGORIES}, n

    def ranked_next(self, cat: str, k: int = 3) -> List[Tuple[str, float]]:
        dist, _ = self.distribution(cat)
        return sorted(((c, p) for c, p in dist.items() if c not in (cat, "Normal")), key=lambda x: -x[1])[:k]

    def forecast(self, src_ip: str, ml_result: Dict[str, Any]) -> Dict[str, Any]:
        self.sync()
        cat = ml_result["predicted_category"]
        stage = _stage(cat)
        dist, n_obs = self.distribution(cat)
        terminal = not any(_stage(c) > stage for c in CATEGORIES)
        # At the last kill-chain stage there is nothing later to reach, so forecast persistence of the attack instead
        p_up = sum(p for c, p in dist.items() if (c != "Normal" if terminal else _stage(c) > stage))

        now = time.time()
        recent = sum(1 for t in self.ip_times.get(src_ip, ()) if now - t <= RATE_WINDOW_SECONDS) + 1
        lookahead = min(MAX_LOOKAHEAD_EVENTS, recent)
        escalation = 1.0 - (1.0 - p_up) ** lookahead

        signal = max(ml_result["attack_probability"], ml_result["anomaly_score"])
        self.global_ewma = 0.30 * signal + 0.70 * self.global_ewma
        if cat == "Normal":
            # A benign verdict only escalates in proportion to how suspicious the flow still looks
            escalation *= max(signal, 0.15)
        escalation = min(0.99, max(0.01, escalation))

        top = self.ranked_next(cat)
        top_txt = ", ".join(f"{c} {p:.0%}" for c, p in top)
        if cat == "Normal" and escalation < 0.30:
            next_stage = "None"
        elif top and top[0][1] >= 0.10:
            next_stage = top[0][0]
        else:
            # No dataset category is a likely follow-on (e.g. after Backdoor): use the MITRE map's description
            next_stage = MITRE_MAP.get(cat, MITRE_MAP["Zero-Day Anomaly"])["next_likely"]
        step_txt = "of the attack persisting" if terminal else "of moving to a later stage"
        reason = (
            f"Kill-chain model (MITRE prior + {n_obs} observed transitions out of {cat}): "
            f"{p_up:.0%} chance per event {step_txt}; {recent} event(s) from {src_ip} in the "
            f"last {RATE_WINDOW_SECONDS // 60}m -> {escalation:.0%} chance of escalation within the next "
            f"{lookahead} event(s). Most likely next: {top_txt}."
        )
        return {
            "escalation_probability": round(float(escalation), 4),
            "predicted_next_stage": next_stage,
            "next_stage_distribution": [{"category": c, "probability": round(p, 4)} for c, p in top],
            "observed_transitions": n_obs,
            "global_ewma": round(float(self.global_ewma), 4),
            "prediction_reason": reason,
        }

    # ---- evaluation -----------------------------------------------------------------------------
    def backtest(self) -> Dict[str, Any]:
        """Walk-forward test over the incident history: predict each attacker's next distinct stage
        using only what was known at that moment, then learn from it. Compared to the static MITRE map."""
        if self.db is None:
            return {"evaluated": 0}
        learner = KillChainPredictor(db=None)
        evaluated = top1 = top3 = baseline = 0
        for row in self.db.get_incident_events_since(0):
            ip, cat = row["src_ip"], row["predicted_category"]
            prev = learner.last_cat.get(ip) if _is_ip(ip) else None
            if prev and prev != "Normal" and cat not in (prev, "Normal"):
                ranked = [c for c, _ in learner.ranked_next(prev)]
                evaluated += 1
                top1 += int(ranked[:1] == [cat])
                top3 += int(cat in ranked)
                baseline += int(static_mitre_guess(prev) == cat)
            learner.observe(ip, cat, _ts(row["timestamp"]))
        pct = lambda x: round(100.0 * x / evaluated, 1) if evaluated else 0.0
        return {
            "evaluated": evaluated,
            "top1_accuracy": pct(top1),
            "top3_accuracy": pct(top3),
            "static_mitre_baseline": pct(baseline),
            "learned_transitions": sum(sum(c.values()) for c in learner.counts.values()),
        }
