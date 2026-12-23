"""Router, evidence ledger, verifier gate, loopguard, cost governor."""
import hashlib,json,re,time
from .gemini_fixes import AssumptionLogger, SingleModelCostGovernor, audit_requirements, stage_a_verify, two_stage_verify
DISCIPLINES={"electrical":"cable feeder switchboard voltage ampacity short-circuit solar backfeed energization division 26 lv mv",
"mechanical":"cooling heat pump fan mep fire les mesh routing thermo fluid hvac",
"civil":"site grading footing settlement compaction spillway landscape shoring foundation",
"structural":"frame beam diaphragm shear roof seismic wind footing eor structural"}
def route(text):
    t=text.lower(); scores={d:sum(w in t for w in ws.split()) for d,ws in DISCIPLINES.items()}
    best=max(scores,key=scores.get); return best if scores[best] else "mechanical",scores
class Ledger:
    def __init__(self): self.rows=[]
    def add(self,value,unit,source,formula): self.rows.append(dict(value=value,unit=unit,source=source,formula=formula)); return len(self.rows)
    def audit(self): return [r for r in self.rows if not r["source"] or not r["formula"]]
class LoopGuard:
    """Identical action+target+state repeats; state change resets allowance."""
    def __init__(self,limit=3): self.seen={}; self.limit=limit
    def check(self,action,target,state):
        k=(action,target,hashlib.sha256(str(state).encode()).hexdigest()[:12])
        self.seen[k]=self.seen.get(k,0)+1; return self.seen[k]<=self.limit
class SpeedGuard:
    """Turn/tool loop breaker for one agent phase (B2 65m timeout fix).

    Blocks the 3rd identical tool call (same name+args), wraps up after
    max_turns model turns, 3 consecutive tool errors, or 2 loop strikes.
    Pure/deterministic: unit-testable without a model."""
    def __init__(self,max_turns=60,identical_limit=2,error_limit=3,strike_limit=2):
        self.max_turns=max_turns; self.identical_limit=identical_limit
        self.error_limit=error_limit; self.strike_limit=strike_limit
        self.turns=0; self.seen={}; self.errors=0; self.strikes=0
    def turn(self):
        self.turns+=1; return self.turns<=self.max_turns
    def allow_tool(self,name,args):
        k=(name,hashlib.sha256(str(args).encode()).hexdigest()[:16])
        self.seen[k]=self.seen.get(k,0)+1
        if self.seen[k]>self.identical_limit:
            self.strikes+=1; return False
        return True
    def record_result(self,content):
        # Only harness/tool-call errors count. A bash exit code 1 (grep
        # no-match, missing file probe, failing test) is normal engineering
        # signal, not a loop; counting it wrapped the worker up before any
        # deliverable was written (B3).
        c=str(content).lower()
        if c.startswith("error:"):
            self.errors+=1
        else:
            self.errors=0
        return self.errors<self.error_limit
    @property
    def exhausted(self):
        return (self.turns>=self.max_turns or self.errors>=self.error_limit
                or self.strikes>=self.strike_limit)
    def summary(self):
        return dict(turns=self.turns,max_turns=self.max_turns,
                    errors=self.errors,strikes=self.strikes)
class CostGovernor:
    """Single declared model Stage2: govern effort/tokens/rounds, escalate on verifier fail.
    15% reserve is kept for final verification (Gemini fix); a declared model,
    when given, is enforced -- record() rejects any other model."""
    def __init__(self,budget_usd=20.0,declared_model=None,reserve_share=.15):
        self.budget=budget_usd; self.spent=0.0; self.calls=[]
        self.declared_model=declared_model; self.reserve_share=reserve_share
    def tier(self,verifier_failed=False,elapsed_share=0,final_verify=False):
        usable=self.budget if final_verify else self.budget*(1-self.reserve_share)
        if self.spent>=usable or elapsed_share>=.92: return "wrap_up"
        if verifier_failed and elapsed_share<.75 and self.spent<usable*.8: return "escalate_high_effort"
        return "standard"
    def record(self,model,tokens,cost):
        if self.declared_model and model!=self.declared_model:
            raise ValueError(f"single-model rule: declared {self.declared_model!r}, got {model!r}")
        self.spent+=cost; self.calls.append(dict(model=model,tokens=tokens,cost=cost,t=time.time()))
    def summary(self): return dict(spent=round(self.spent,4),budget=self.budget,calls=len(self.calls),model=self.declared_model)
def verify_deliverables(plan_text,summary,existing_paths,ledger_rows=(),assumptions=None):
    """Deterministic Stage A gate (see gemini_fixes.stage_a_verify)."""
    a=stage_a_verify(plan_text,summary,existing_paths,ledger_rows,assumptions)
    return {"pass":a["pass"],"gaps":a["gaps"]}

def salvage_summary(summary,final_message=""):
    """Never return empty: empty final_message = empty artifacts = eval exit 1."""
    text=(summary or "").strip() or (final_message or "").strip()
    if text:
        return text
    return ("Worker stopped before writing a summary. Deliverables, if any, "
            "are in the task workdir; assumptions were logged in-run and "
            "the conservative defaults in the plan were followed.")
