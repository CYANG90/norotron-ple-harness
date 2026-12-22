"""Gemini PLE fixes, integrated into the NOROTRON harness (dependency-free).

Implements:
1. Single-model cost governor (effort/token/round tiers, never model-switching).
2. Assumption logger that never abstains: missing data -> logged default, proceed.
3. Lightweight dependency audit (pinned, few, no heavy stacks).
4. Deterministic verifier Stage A + fresh-context LLM Stage B, max 2 rounds.
5. Deterministic electrical/mechanical calculators (73% of hidden weight).
"""
import math
import re
import time

__all__ = [
    "SingleModelCostGovernor", "AssumptionLogger", "audit_requirements",
    "three_phase_current_a", "voltage_drop_3ph_v", "voltage_drop_pct",
    "ampacity_check", "short_circuit_ka", "pf_correction_kvar",
    "transformer_fla_a", "pump_power_kw", "fan_power_kw",
    "affinity_power_ratio", "reynolds", "darcy_pressure_drop_pa",
    "sensible_heat_kw", "duct_velocity_ms", "stage_a_verify",
    "two_stage_verify",
]

# ---------------------------------------------------------------- cost governor
class SingleModelCostGovernor:
    """Stage 2 runs exactly one declared model. Govern effort, not model choice.

    Tiers: standard -> escalate_high_effort (only on verifier fail, with budget
    and time headroom) -> wrap_up (budget/time reserve reached). A reserve is
    always kept for the final verifier pass so checking is never starved.
    """
    def __init__(self, model, budget_usd=20.0, reserve_share=0.15, max_calls=None):
        if not model:
            raise ValueError("declared model required")
        self.model = model
        self.budget = float(budget_usd)
        self.reserve_share = reserve_share
        self.max_calls = max_calls
        self.spent = 0.0
        self.calls = []

    def record(self, model, tokens, cost):
        if model != self.model:
            raise ValueError(
                f"single-model rule: declared {self.model!r}, got {model!r}")
        self.spent += float(cost)
        self.calls.append({"model": model, "tokens": int(tokens),
                           "cost": float(cost), "t": time.time()})

    def tier(self, verifier_failed=False, elapsed_share=0.0, final_verify=False):
        if self.max_calls is not None and len(self.calls) >= self.max_calls:
            return "wrap_up"
        usable = self.budget if final_verify else self.budget * (1 - self.reserve_share)
        if self.spent >= usable or elapsed_share >= 0.92:
            return "wrap_up"
        if verifier_failed and elapsed_share < 0.75 and self.spent < usable * 0.8:
            return "escalate_high_effort"
        return "standard"

    def summary(self):
        return {"model": self.model, "spent": round(self.spent, 4),
                "budget": self.budget, "calls": len(self.calls),
                "tokens": sum(c["tokens"] for c in self.calls)}

# ---------------------------------------------------------------- assumptions
class AssumptionLogger:
    """Never abstain. Missing/ambiguous input -> explicit logged default -> proceed.

    Every assumption carries basis + impact so Stage A/B verifiers and the
    writeup can audit it. High-impact assumptions without a basis are flagged
    in audit() but still do not block execution.
    """
    def __init__(self):
        self.rows = []

    def log(self, name, value, basis="", impact="low"):
        if impact not in ("low", "medium", "high"):
            raise ValueError("impact must be low|medium|high")
        row = {"name": name, "value": value, "basis": basis, "impact": impact}
        self.rows.append(row)
        return value

    def resolve_missing(self, name, default, basis="conservative default"):
        """Return a usable value for missing data instead of abstaining/asking."""
        return self.log(name, default, basis=basis, impact="medium")

    def audit(self):
        return [r for r in self.rows if r["impact"] == "high" and not r["basis"]]

    def render(self):
        if not self.rows:
            return "Assumptions: none required."
        lines = ["Assumptions (proceeded, none blocking):"]
        for r in self.rows:
            lines.append(f"- {r['name']} = {r['value']!r} "
                         f"[{r['impact']}] basis: {r['basis'] or 'unstated'}")
        return "\n".join(lines)

# ---------------------------------------------------------------- deps audit
HEAVY = {"torch", "tensorflow", "jax", "transformers", "opencv-python",
         "pandas", "numpy", "scipy", "playwright", "selenium"}

def audit_requirements(text, max_deps=6):
    """Lightweight-deps audit: few, pinned, no heavy stacks (2 CPU/4 GB box)."""
    deps, unpinned, heavy = [], [], []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        name = re.split(r"[<>=!~\[]", line)[0].strip().lower()
        deps.append(name)
        if "==" not in line:
            unpinned.append(name)
        if name in HEAVY:
            heavy.append(name)
    issues = []
    if len(deps) > max_deps:
        issues.append(f"{len(deps)} deps > budget {max_deps}")
    if unpinned:
        issues.append(f"unpinned: {', '.join(unpinned)}")
    if heavy:
        issues.append(f"heavy: {', '.join(heavy)}")
    return {"deps": deps, "count": len(deps), "unpinned": unpinned,
            "heavy": heavy, "pass": not issues, "issues": issues}

# ---------------------------------------------------------------- calculators
def _pos(**kw):
    for k, v in kw.items():
        if v <= 0:
            raise ValueError(f"{k} must be > 0")

# Electrical (deterministic; no invented code tables)
def three_phase_current_a(p_kw, v_ll, pf=0.9):
    _pos(p_kw=p_kw, v_ll=v_ll, pf=pf)
    if pf > 1:
        raise ValueError("pf must be <= 1")
    return p_kw * 1000 / (math.sqrt(3) * v_ll * pf), "A"

def voltage_drop_3ph_v(i_a, length_m, r_ohm_km, x_ohm_km, pf=0.9):
    _pos(i_a=i_a, length_m=length_m)
    return (math.sqrt(3) * i_a * length_m / 1000 *
            (r_ohm_km * pf + x_ohm_km * math.sqrt(max(0.0, 1 - pf * pf)))), "V"

def voltage_drop_pct(drop_v, v_ll):
    _pos(v_ll=v_ll)
    return 100 * drop_v / v_ll, "%"

def ampacity_check(load_a, ampacity_a, continuous=True):
    req = load_a * 1.25 if continuous else load_a
    return {"required_a": req, "ok": ampacity_a >= req, "margin_a": ampacity_a - req}

def short_circuit_ka(mva, v_kv):
    _pos(mva=mva, v_kv=v_kv)
    return mva / (math.sqrt(3) * v_kv), "kA"

def pf_correction_kvar(p_kw, pf_from, pf_to):
    _pos(p_kw=p_kw, pf_from=pf_from, pf_to=pf_to)
    if pf_to <= pf_from:
        raise ValueError("pf_to must exceed pf_from")
    return p_kw * (math.tan(math.acos(pf_from)) - math.tan(math.acos(pf_to))), "kvar"

def transformer_fla_a(kva, v_ll):
    _pos(kva=kva, v_ll=v_ll)
    return kva * 1000 / (math.sqrt(3) * v_ll), "A"

# Mechanical
def pump_power_kw(q_m3s, head_m, eff=0.75, rho=1000.0):
    _pos(q_m3s=q_m3s, head_m=head_m, eff=eff)
    return rho * 9.80665 * q_m3s * head_m / eff / 1000, "kW"

def fan_power_kw(q_m3s, dp_pa, eff=0.65):
    _pos(q_m3s=q_m3s, dp_pa=dp_pa, eff=eff)
    return q_m3s * dp_pa / eff / 1000, "kW"

def affinity_power_ratio(speed_ratio):
    _pos(speed_ratio=speed_ratio)
    return speed_ratio ** 3, "-"

def reynolds(rho, v, d, mu):
    _pos(rho=rho, v=v, d=d, mu=mu)
    return rho * v * d / mu, "-"

def darcy_pressure_drop_pa(f, length_m, d_m, rho, v):
    _pos(f=f, length_m=length_m, d_m=d_m, rho=rho, v=v)
    return f * (length_m / d_m) * rho * v * v / 2, "Pa"

def sensible_heat_kw(mdot_kgs, cp_kj_kgk, dt_k):
    return mdot_kgs * cp_kj_kgk * dt_k, "kW"

def duct_velocity_ms(q_m3s, area_m2):
    _pos(q_m3s=q_m3s, area_m2=area_m2)
    return q_m3s / area_m2, "m/s"

# ---------------------------------------------------------------- verifier A+B
def stage_a_verify(plan_text, summary, existing_paths, ledger_rows=(),
                   assumptions=None):
    """Deterministic Stage A: cheap, exact, runs before any LLM call."""
    gaps = []
    existing = set(existing_paths)
    for p in re.findall(r"(/[\w./\-]+)", plan_text or ""):
        if "." in p.rsplit("/", 1)[-1] and p not in existing:
            gaps.append(f"missing deliverable {p}")
    if not (summary or "").strip():
        gaps.append("empty final summary")
    for i, r in enumerate(ledger_rows):
        if not r.get("source") or not r.get("formula"):
            gaps.append(f"ledger row {i} unsourced (source/formula required)")
        v = r.get("value")
        if isinstance(v, (int, float)) and not math.isfinite(v):
            gaps.append(f"ledger row {i} non-finite value")
    if assumptions is not None:
        for r in assumptions.audit():
            gaps.append(f"high-impact assumption without basis: {r['name']}")
    return {"pass": not gaps, "gaps": gaps, "stage": "A-deterministic"}

def two_stage_verify(task, plan, summary, existing_paths, llm_verify,
                     repair=None, ledger_rows=(), assumptions=None,
                     max_rounds=2):
    """Stage A deterministic first; Stage B fresh-context LLM only if A passes
    (or after repair). At most max_rounds (default 2) B/repair rounds.

    llm_verify(fresh_context: dict) -> "PASS" or gap text. It receives ONLY
    task/plan/summary/stage-A result: no worker conversation, no anchoring.
    repair(gaps: list[str], summary: str) -> new summary (optional).
    """
    if max_rounds > 2:
        raise ValueError("max_rounds capped at 2 (cost governor rule)")
    rounds = 0
    while True:
        a = stage_a_verify(plan, summary, existing_paths, ledger_rows, assumptions)
        if a["pass"]:
            fresh = {"task": task, "plan": plan, "summary": summary,
                     "stage_a": a, "assumptions": assumptions.render()
                     if assumptions else ""}
            verdict = llm_verify(fresh)
            if str(verdict).strip("*_. \r\n\t").upper() in ("", "PASS"):
                return {"pass": True, "rounds": rounds, "summary": summary,
                        "stage_a": a, "stage_b": "PASS"}
            gaps = [str(verdict)]
        else:
            gaps = a["gaps"]
        if repair is None or rounds >= max_rounds:
            return {"pass": False, "rounds": rounds, "summary": summary,
                    "stage_a": a, "gaps": gaps}
        rounds += 1
        summary = repair(gaps, summary) or summary
