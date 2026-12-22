# NOROTRON harness — PLE
Verification-first: planner -> worker -> deterministic Stage A gate -> independent
verifier (fresh context, max 2 fix rounds), evidence ledger, unit/dimension checker,
deterministic electrical/mechanical/structural/civil calculators
(`norotron/calculators.py`), loopguard, single-model cost governor (token/call
budget, 15% reserve for final verification, escalate only on verifier fail;
`TOKEN_BUDGET`/`MAX_MODEL_CALLS` env overrides), assumption logger (never
abstain: missing data -> logged conservative default -> proceed), lightweight
deps audit at startup. Gemini-review fixes integrated in
`norotron/gemini_fixes.py` and wired in `serve.py` (Stage A before verifier LLM,
assumptions parsed/rendered, governor records every model call and rejects any
non-declared model). Base protocol: official plan-verify sample (Apache-2.0).
No keys in repo; evaluator injects MODEL_*/OPENAI_*.
