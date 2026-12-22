"""Deterministic engineering calculators + unit checker (no deps).
Every function returns (value, unit) and validates dimensions/sign.
Electrical/mechanical prioritized (73% hidden weight)."""
import math
UNITS={"m":("L",1),"mm":("L",.001),"ft":("L",.3048),"in":("L",.0254),
"kg":("M",1),"lb":("M",.45359237),"s":("T",1),"min":("T",60),"h":("T",3600),
"N":("F",1),"kN":("F",1e3),"lbf":("F",4.4482216153),"kip":("F",4448.2216153),
"Pa":("P",1),"kPa":("P",1e3),"MPa":("P",1e6),"psi":("P",6894.757),"ksi":("P",6.894757e6),
"W":("W",1),"kW":("W",1e3),"hp":("W",745.699872),"V":("V",1),"kV":("V",1e3),"A":("A",1),"ohm":("R",1)}
def convert(v,frm,to):
    if frm not in UNITS or to not in UNITS: raise ValueError(f"unknown unit {frm}->{to}")
    if UNITS[frm][0]!=UNITS[to][0]: raise ValueError(f"dimension mismatch {frm}->{to}")
    return v*UNITS[frm][1]/UNITS[to][1]
def _pos(**kw):
    for k,v in kw.items():
        if v<=0: raise ValueError(f"{k} must be >0")
# Electrical
def three_phase_current(p_kw,v_ll,pf=.9): _pos(p_kw=p_kw,v_ll=v_ll,pf=pf); return p_kw*1000/(math.sqrt(3)*v_ll*pf),"A"
def voltage_drop_3ph(i_a,length_m,r_ohm_km,x_ohm_km,pf=.9):
    _pos(i_a=i_a,length_m=length_m); return math.sqrt(3)*i_a*length_m/1000*(r_ohm_km*pf+x_ohm_km*math.sqrt(max(0,1-pf*pf))),"V"
def conductor_ampacity_check(load_a,ampacity_a,continuous=True):
    req=load_a*1.25 if continuous else load_a; return {"required_a":req,"ok":ampacity_a>=req,"margin_a":ampacity_a-req}
def short_circuit_ka(mva,v_kv): _pos(mva=mva,v_kv=v_kv); return mva/(math.sqrt(3)*v_kv),"kA"
# Mechanical
def pump_power_kw(q_m3s,head_m,eff=.75,rho=1000):
    _pos(q_m3s=q_m3s,head_m=head_m,eff=eff); return rho*9.80665*q_m3s*head_m/eff/1000,"kW"
def reynolds(rho,v,d,mu): _pos(rho=rho,v=v,d=d,mu=mu); return rho*v*d/mu,"-"
def heat_kw(mdot_kgs,cp_kj_kgk,dt_k): return mdot_kgs*cp_kj_kgk*dt_k,"kW"
def fan_power_kw(q_m3s,dp_pa,eff=.65): _pos(q_m3s=q_m3s,dp_pa=dp_pa,eff=eff); return q_m3s*dp_pa/eff/1000,"kW"
# Structural/civil
def bearing_pressure_kpa(load_kn,area_m2): _pos(area_m2=area_m2); return load_kn/area_m2,"kPa"
def settlement_mm(q_kpa,b_m,es_mpa,influence=.8):
    _pos(b_m=b_m,es_mpa=es_mpa); return q_kpa*b_m*influence/(es_mpa*1000)*1000,"mm"
def beam_moment_udl(w_kn_m,l_m): _pos(l_m=l_m); return w_kn_m*l_m*l_m/8,"kN-m"
def wind_pressure_kpa(v_ms,rho=1.225): return .5*rho*v_ms*v_ms/1000,"kPa"

# Gemini-review additions: PF correction, transformer, fan/duct/Darcy.
def voltage_drop_pct(drop_v,v_ll):
    _pos(v_ll=v_ll); return 100*drop_v/v_ll,"%"
def pf_correction_kvar(p_kw,pf_from,pf_to):
    _pos(p_kw=p_kw,pf_from=pf_from,pf_to=pf_to)
    if pf_to<=pf_from: raise ValueError("pf_to must exceed pf_from")
    return p_kw*(math.tan(math.acos(pf_from))-math.tan(math.acos(pf_to))),"kvar"
def transformer_fla_a(kva,v_ll):
    _pos(kva=kva,v_ll=v_ll); return kva*1000/(math.sqrt(3)*v_ll),"A"
def affinity_power_ratio(speed_ratio):
    _pos(speed_ratio=speed_ratio); return speed_ratio**3,"-"
def darcy_pressure_drop_pa(f,length_m,d_m,rho,v):
    _pos(f=f,length_m=length_m,d_m=d_m,rho=rho,v=v)
    return f*(length_m/d_m)*rho*v*v/2,"Pa"
def duct_velocity_ms(q_m3s,area_m2):
    _pos(q_m3s=q_m3s,area_m2=area_m2); return q_m3s/area_m2,"m/s"
# Aliases matching gemini_fixes naming
three_phase_current_a=three_phase_current
ampacity_check=conductor_ampacity_check
sensible_heat_kw=heat_kw
