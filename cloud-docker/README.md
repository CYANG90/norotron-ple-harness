# PLE free cloud Docker route — verdict Dec 22, 2026

## Winner: GitHub Actions (public repo)
PLE kit check/eval needs a real Docker daemon: Harbor runs task + harness +
verifier containers (nested Docker). Only GitHub Actions gives that free.

| Route | Docker daemon | Free limits | PLE fit |
|---|---|---|---|
| **GitHub Actions, public repo** | Yes, preinstalled on ubuntu-latest | Standard runners free/unlimited minutes in public repos; 4 vCPU / 16 GB RAM; 6 h/job cap; ~14 GB documented disk (often more free); 20 concurrent jobs (Free); artifact storage 500 MB (Free) | **Best.** validate+build free, no secrets. check/eval need secrets (below). Split eval by task subsets to stay under 6 h and disk. |
| GitHub Actions, private repo | Yes | ~2,000 Linux min/mo included (Free), then billed; 2 vCPU / 8 GB | Works for kit check; full 29-task eval can burn the month. Prefer public harness repo (entry must be public GitHub anyway) with secrets in Actions secrets. |
| Kaggle Notebook | No — you are *inside* Kaggle's container; no daemon for Harbor | CPU 4 cores / 30 GB RAM, 12 h session, 20 GB /kaggle/working | Validate + unit tests only (see notebook). Cannot run kit check/eval containers. |
| Google Colab free | No — containerisation to circumvent policy is disallowed; no daemon | Up to 12 h, dynamic/unpublished limits, idle termination | Validate + unit tests only. Not a Docker host. |

## Package
- `.github/workflows/ple-cloud-docker.yml` — copy into the harness GitHub
  repo (harness at `harness/`, or set the `harness_path` input; final entry
  repo root must hold submission.yaml, so use `.` there).
  Modes: `validate-build` (default, zero secrets/spend: unit tests,
  `kit validate`, Docker `kit build`), `check` (`kit check --no-smoke`),
  `eval` (dev subset, `--trials 1`, uploads results/artifacts only).
- `ple-validate-only.ipynb` — Kaggle/Colab fallback: clone kit+harness,
  unit tests, `kit validate`. Explicitly cannot do Docker check/eval.

## Secrets / cost honesty
- No secrets in this package. Add in repo Settings > Secrets and variables >
  Actions: `HF_TOKEN` (read token, gated dev set), `MODEL_PROXY_URL`,
  `MODEL_PROXY_KEY`. Manual `workflow_dispatch` only; never on pull_request.
- Compute is free on a public repo; **model calls are not automatically
  free**: google-cloud proxy bills your GCP/Vertex project, own-model keys
  bill that provider. Gemini Pro subscription is not an API key. Stage 2
  sponsored models are free in evaluation only.
- Disk: task images ~10 GB class; run eval in subsets (e.g. 5 tasks),
  `--trials 1`, download results, delete old artifacts (500 MB Free cap).

## Next step for parent/CHIZZO
Push harness to a public GitHub repo with this workflow, run
`validate-build` first (proves free Docker build), then add secrets and run
`check`, then eval 5 dev tasks. No PC Docker install needed.
