import sys,pathlib; sys.path.insert(0,str(pathlib.Path(__file__).parents[1]))
from norotron.calculators import *
from norotron.core import *
def test_units():
    assert abs(convert(1,"ft","m")-.3048)<1e-9
    try: convert(1,"m","kg"); assert False
    except ValueError: pass
def test_electrical():
    i,u=three_phase_current(100,480,.9); assert u=="A" and 130<i<140
    assert conductor_ampacity_check(100,125)["ok"]
    assert not conductor_ampacity_check(100,120)["ok"]
def test_mechanical():
    kw,_=pump_power_kw(.1,20,.75); assert 25<kw<27
    assert reynolds(1000,2,.1,.001)[0]==200000
def test_core():
    assert route("lv cable sizing feeder voltage")[0]=="electrical"
    g=LoopGuard(2); assert g.check("exec","ls","a") and g.check("exec","ls","a") and not g.check("exec","ls","a")
    assert g.check("exec","ls","b")  # state-advancing retry allowed
    c=CostGovernor(10); assert c.tier(True,.5)=="escalate_high_effort"; c.record("m",100,10); assert c.tier()=="wrap_up"
    assert verify_deliverables("write /app/out/report.md","done",["/app/out/report.md"])["pass"]
    assert not verify_deliverables("write /app/out/report.md","done",[])["pass"]

def test_gemini_integration():
    # Assumption logger: never abstains, audits high-impact/no-basis
    a=AssumptionLogger(); assert a.resolve_missing("bearing_kpa",100)==100
    a.log("live_load",5,basis="",impact="high"); assert len(a.audit())==1
    # Stage A deterministic gate via core.verify_deliverables
    assert verify_deliverables("write /app/out/r.md","done",["/app/out/r.md"])["pass"]
    assert not verify_deliverables("write /app/out/r.md","",["/app/out/r.md"])["pass"]
    # Single-model governor reserve + declared-model enforcement
    g=CostGovernor(10,declared_model="m1"); g.record("m1",100,8.6)
    assert g.tier()=="wrap_up" and g.tier(final_verify=True)=="standard"
    try: g.record("other",1,0); assert False
    except ValueError: pass
    # Deps audit + Gemini calculators merged into calculators.py
    assert audit_requirements("openai==3.26.1\nwebsockets==15.0.1\n")["pass"]
    assert pf_correction_kvar(100,.8,.95)[0]>40
    assert transformer_fla_a(500,480)[0]>600
    assert affinity_power_ratio(.5)[0]==.125
    assert darcy_pressure_drop_pa(.02,10,.1,1000,2)[0]==4000
    assert duct_velocity_ms(2,.5)[0]==4

def test_speed_guard():
    g=SpeedGuard(max_turns=3)
    assert g.allow_tool("bash",'{"command":"ls"}')
    assert g.allow_tool("bash",'{"command":"ls"}')
    assert not g.allow_tool("bash",'{"command":"ls"}')  # 3rd identical blocked
    assert g.allow_tool("bash",'{"command":"pwd"}')  # new approach allowed
    assert not g.allow_tool("bash",'{"command":"ls"}')  # 2nd strike
    assert g.exhausted
    e=SpeedGuard()
    assert e.record_result("error: x") and e.record_result("error: y")
    assert not e.record_result("error: z") and e.exhausted
    t=SpeedGuard(max_turns=2); t.turn(); assert not t.exhausted
    t.turn(); assert t.exhausted
    ok=SpeedGuard(); ok.record_result("error: x"); ok.record_result("exit code 0\nfine")
    assert ok.errors==0 and not ok.exhausted
    # B3 regression: normal bash exit-1 probes are NOT loop errors
    b=SpeedGuard()
    for _ in range(5):
        assert b.record_result("exit code 1\ngrep: no match")
    assert b.errors==0 and not b.exhausted
    # salvage: never empty final summary
    assert salvage_summary("", "") and "stopped" in salvage_summary("", "")
    assert salvage_summary("  done ", "")=="done"
    assert salvage_summary("", "final text")=="final text"

def test_files_guard():
    # A empty-artifact regression: grader reads files, not final_message
    task="Write the takeoff to /app/files/takeoff.xlsx and /app/files/memo.md."
    assert deliverable_paths(task,"/app")==["/app/files/takeoff.xlsx","/app/files/memo.md"]
    assert deliverable_paths("see /etc/passwd.txt and output/r.md","/app")==["/app/output/r.md"]
    sizes=parse_file_sizes("  120 ./files/memo.md\n    0 ./files/takeoff.xlsx\n  120 total\n","/app")
    assert sizes=={"/app/files/memo.md":120,"/app/files/takeoff.xlsx":0}
    gaps=files_gaps(task,"","/app",sizes,{})
    assert len(gaps)==1 and "takeoff.xlsx" in gaps[0]  # empty = gap
    assert files_gaps(task,"","/app",{"/app/files/takeoff.xlsx":9,"/app/files/memo.md":9},{})==[]
    # no named paths + nothing created -> gap; created non-empty -> pass
    assert files_gaps("do the task","","/app",{"/app/input.csv":50},{"/app/input.csv":50})
    assert files_gaps("do the task","","/app",{"/app/out.md":5},{})==[]
    # unchanged input alone does not count as created
    assert files_gaps("do it","","/app",{"/app/in.csv":5},{"/app/in.csv":5})
    # mep-routing regression: named paths are unchanged INPUTS, worker
    # wrote nothing -> gap (exporter captures created/modified only)
    t2="Use /app/files/input.csv and /app/files/spec.md to route it."
    sz={"/app/files/input.csv":50,"/app/files/spec.md":60}
    assert any("created or modified" in g for g in files_gaps(t2,"","/app",sz,dict(sz)))
    # modified deliverable counts
    assert files_gaps(t2,"","/app",{**sz,"/app/files/spec.md":61},dict(sz))==[]
    # deliverable folder named, nothing under it -> gap
    assert files_gaps("Put it in /app/files/submission/ please","","/app",sz,dict(sz))
    assert deliverable_paths("in /app/files/submission/ done","/app")==["/app/files/submission/"]
    c=salvage_file_content("key result 42","/app/files/memo.md")
    assert "SALVAGE" in c and "key result 42" in c and len(c)>50

if __name__=="__main__":
    test_units();test_electrical();test_mechanical();test_core();test_gemini_integration();test_speed_guard();test_files_guard();print("ALL TESTS OK")
