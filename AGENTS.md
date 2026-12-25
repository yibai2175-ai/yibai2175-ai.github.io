# Yibai Studio × ActionBridge Labs Pages — Repository Rules (`AGENTS.md`)

## 1. Architecture & Key Paths
- `index.html`, `lab/`, `guides/`, `case-studies/`: English interactive tools, 60fps STEM Lab, and documentation.
- `jp/`: Japanese mirrors — keep EN and JP tools, presets, and audit checks in strict parity.
- `llms.txt` & `llms-full.txt`: Machine-readable site indexes for AI agents.
- `demos/`: Frozen showcase demos (including `demos/newyear-2027/*`).
- `.github/workflows/qa.yml`: Automated site QA workflow (Playwright & link/content checks).

## 2. Verification Before Push
- Confirm `.github/workflows/qa.yml` checks pass on PRs (zero console errors, desktop `1280x720` and mobile layout sanity).
- Verify all modified internal/external links return `HTTP 200` and EN/JP regex/preset behavior remains identical.
- Verify `git status` shows zero unintended edits outside the scoped pages.

## 3. Non-Negotiable Invariants
1. **Immutable Showcase Demos**: NEVER modify, move, or re-encode files under `demos/newyear-2027/*` (SHA-256 must stay unchanged).
2. **EN/JP Parity**: Whenever upgrading an interactive tool or preset in English, synchronize the matching `jp/` tool and `llms.txt` in the same change.
3. **No Retired Monthly Links**: Keep retired monthly subscription links and recurring-billing copy absent from all pages unless explicitly re-enabled after buyer QA.
4. **Public Privacy & Clean Assets**: Only reference general Applied Physics / software engineering background; never commit local file paths, credentials, or personal identifying information.
