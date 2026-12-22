import pathlib, sys
sys.path.insert(0, str(pathlib.Path(__file__).parents[1]))
from norotron.gemini_fixes import *

def test_cost_governor_single_model():
    g = SingleModelCostGovernor("gemini-4-carbon", budget_usd=10)
    assert g.tier() == "standard"
    assert g.tier(verifier_failed=True, elapsed_share=0.5) == "escalate_high_effort"
    try:
        g.record("other-model", 100, 1); assert False
    except ValueError:
        pass
    g.record("gemini-4-carbon", 1000, 8.6)  # past 85% usable, reserve kept
    assert g.tier() == "wrap_up"
    assert g.tier(final_verify=True) == "standard"  # reserve spendable on verify
    assert g.summary()["calls"] == 1

def test_assumption_logger_never_abstains():
    a = AssumptionLogger()
    v = a.resolve_missing("soil_bearing_kpa", 100, basis="conservative default")
    assert v == 100  # proceeds, no abstain/ask
    a.log("live_load", 5, basis="", impact="high")
    assert len(a.audit()) == 1
    assert "soil_bearing_kpa" in a.render()

def test_deps_audit():
    ok = audit_requirements("openai==3.26.1\nwebsockets==15.0.1\n")
    assert ok["pass"] and ok["count"] == 2
    bad = audit_requirements("torch\nnumpy>=1.0\n")
    assert not bad["pass"] and "torch" in bad["heavy"] and bad["unpinned"]

def test_calculators_elec_mech():
    i, u = three_phase_current_a(100, 480, 0.9); assert u == "A" and 130 < i < 140
    assert ampacity_check(100, 125)["ok"] and not ampacity_check(100, 120)["ok"]
    assert pf_correction_kvar(100, 0.8, 0.95)[0] > 40
    assert transformer_fla_a(500, 480)[0] > 600
    kw, _ = pump_power_kw(0.1, 20, 0.75); assert 25 < kw < 27
    assert affinity_power_ratio(0.5)[0] == 0.125
    assert reynolds(1000, 2, 0.1, 0.001)[0] == 200000
    assert darcy_pressure_drop_pa(0.02, 10, 0.1, 1000, 2)[0] == 4000
    assert duct_velocity_ms(2, 0.5)[0] == 4

def test_two_stage_a_before_b_max2():
    calls = []
    def llm(fresh):
        calls.append(fresh)
        assert set(fresh) == {"task", "plan", "summary", "stage_a", "assumptions"}
        return "PASS"
    # Stage A fails (missing deliverable): LLM B must not be called; repair fixes.
    def repair(gaps, summary):
        return summary + " fixed"
    r = two_stage_verify("t", "write /app/out/report.md", "done",
                         ["/app/out/report.md"], llm, repair=repair)
    assert r["pass"] and len(calls) == 1
    # Persistent B failure: exactly max 2 repair rounds, then stop.
    n = {"repair": 0}
    def bad_llm(fresh): return "1. gap"
    def counting_repair(gaps, summary):
        n["repair"] += 1; return summary
    r2 = two_stage_verify("t", "write /app/out/report.md", "done",
                          ["/app/out/report.md"], bad_llm, repair=counting_repair)
    assert not r2["pass"] and n["repair"] == 2 and r2["rounds"] == 2
    try:
        two_stage_verify("t", "p", "s", [], llm, max_rounds=3); assert False
    except ValueError:
        pass

if __name__ == "__main__":
    test_cost_governor_single_model(); test_assumption_logger_never_abstains()
    test_deps_audit(); test_calculators_elec_mech(); test_two_stage_a_before_b_max2()
    print("ALL TESTS OK")
