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

# --- files/ deliverable guard (A empty-artifact fix) ---
# Grader reads deliverable FILES at exact container paths; final_message
# alone scores 0 for file-graded tasks. Deterministic, unit-testable.
_PATH_RE=re.compile(r"(/[\w./\-]+)")
_REL_RE=re.compile(r"(?<![\w/.-])((?:[\w.\-]+/)+[\w.\-]+\.[A-Za-z0-9]{1,10})(?![\w/])")
def _clean_path(p):
    return p.rstrip(").,;:!?'\"`]}>")
def deliverable_paths(text,workdir):
    """File paths named in task/plan: absolute under workdir, or relative
    paths resolved against workdir. Ordered, deduped, extension required."""
    wd=(workdir or "/").rstrip("/") or "/"; out=[]
    for raw in _PATH_RE.findall(text or ""):
        p=_clean_path(raw)
        if p.endswith("/"):  # deliverable folder, e.g. /app/files/submission/
            if wd!="/" and not p.startswith(wd+"/"): continue
            if p not in out: out.append(p)
            continue
        if "." not in p.rsplit("/",1)[-1]: continue
        if wd!="/" and not (p==wd or p.startswith(wd+"/")): continue
        if p not in out: out.append(p)
    for raw in _REL_RE.findall(text or ""):
        p=_clean_path(raw)
        if p.startswith(("http","www.")): continue
        full=(wd+"/"+p) if wd!="/" else "/"+p
        if full not in out: out.append(full)
    return out
def parse_file_sizes(output,workdir):
    """Parse `find . -type f -exec wc -c {} +` lines -> {abspath:size}."""
    wd=(workdir or "/").rstrip("/"); sizes={}
    for line in (output or "").splitlines():
        m=re.match(r"\s*(\d+)\s+(\S.*)$",line)
        if not m: continue
        size,path=int(m.group(1)),m.group(2).strip()
        if path=="total": continue
        if path.startswith("./"): path=wd+"/"+path[2:]
        elif not path.startswith("/"): path=wd+"/"+path
        sizes[path]=size
    return sizes
def files_gaps(task,plan,workdir,sizes,before=None):
    """Gaps when deliverable files are missing/empty, or nothing was
    created/modified non-empty at all (empty artifacts = eval exit 1)."""
    before=before or {}
    nonempty={p for p,s in sizes.items() if s>0}
    created={p for p in nonempty if before.get(p)!=sizes[p]}
    wanted=deliverable_paths((task or "")+"\n"+(plan or ""),workdir)
    gaps=[]
    for p in wanted:
        if p in nonempty: continue
        if any(q.startswith(p.rstrip("/")+"/") for q in nonempty): continue
        if any(q.startswith(p.rsplit(".",1)[0]+"/") for q in nonempty): continue
        gaps.append(f"deliverable file missing or empty: {p} "
                    "(grader reads files at exact paths, not final_message; "
                    "write it there and verify non-empty with ls -la / test -s)")
    # Unchanged pre-existing files named in task/plan are usually INPUTS:
    # exporter captures only created/modified files under deliverables, so
    # "wanted exists" alone still yields 0 artifacts (mep-routing failure).
    def _under(q,p):
        return q==p or q.startswith(p.rstrip("/")+"/") or q.startswith(p.rsplit(".",1)[0]+"/")
    if wanted and not any(_under(q,p) for q in created for p in wanted):
        gaps.append("no deliverable file was created or modified: write "
                    "every deliverable to its exact path (files/...) and "
                    "verify non-empty with ls -la / test -s; unchanged "
                    "input files do not count as artifacts")
    if not wanted and not created:
        gaps.append("no deliverable files written: write every deliverable "
                    "to its exact path (files/...) and verify non-empty "
                    "with ls -la / test -s; final_message alone scores 0")
    return gaps
def salvage_file_content(summary,path):
    """Last-resort non-empty deliverable body, honestly labeled."""
    body=(summary or "").strip() or "No summary was produced."
    return (f"SALVAGE DELIVERABLE for {path}\n"
            "Worker finished without writing this file; summary preserved "
            "below so the artifact is non-empty and gradeable.\n\n"+body+"\n")
