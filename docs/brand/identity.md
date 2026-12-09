# OpsWeft Brand Identity & Usage Standard

## 1. Product Identity

- **Official Product Name:** `OpsWeft` *(strict ASCII spelling)*
- **Descriptor:** Incident Intelligence & Verified Remediation Platform
- **Tagline:** Signals in. Verified recovery out.
- **Core Operational Lifecycle:**
  `OBSERVE -> DETECT -> CORRELATE -> INVESTIGATE -> DECIDE -> APPROVE -> REMEDIATE -> VERIFY -> REPORT`
- **Target Public Repository:** `https://github.com/gshnup/opsweft` *(not yet created/pushed; namespace checked offline on 2026-12-09)*
- **Internal Package Compatibility:** The Python distribution package (`incident-platform`), import path (`incident_platform`), SQLite tables, API routes (`/api/v1/*`), and Prometheus metric identifiers (`incident_*`) remain unchanged to preserve compatibility and audit continuity.

---

## 2. Positioning & Engineering Voice

OpsWeft connects infrastructure observability, evidence-grounded AI synthesis, deterministic safety gates, bound operator approvals, allowlisted Ansible automation, and consecutive-poll recovery verification inside one auditable operational lifecycle.

### Copywriting Rules
- Emphasize reliability, deterministic authority, observability provenance, operator control, and verified recovery.
- Avoid generic AI-startup hype, claims of unsupervised autonomous production readiness, or unsupported ML superiority claims.
- Keep **Alert Severity** (`critical`, `warning`, `info`) strictly distinct from **AI Investigation Confidence** (`high`, `medium`, `low`).

---

## 3. Visual Identity & Color System

Minimalist dark-neutral visual language designed for clarity in SRE tools, markdown documentation, and single-page console views.

| Token | Hex | Usage |
|---|---|---|
| Primary Surface | `#0F172A` | Primary card, SVG tile background, console canvas |
| Secondary Surface | `#1E293B` | Elevated panels, borders, container frames |
| Primary Text | `#F8FAFC` | Headings, wordmark, crisp metric readouts |
| Muted Text | `#94A3B8` | Structural dividers, secondary metadata, warp lines |
| Controlled Accent | `#0EA5E9` | Verified signal badge, interactive primary focus, active weave node |

- **Constraints:** No heavy gradients, no decorative AI brain/sparkle clipart, no synthetic dashboard illustrations, and zero external CSS/font CDN dependencies in embedded console HTML.

---

## 4. Brand Assets

- [logo.svg](./logo.svg): Horizontal vector lockup (`360x72`) embedding the OpsWeft weave emblem, ASCII wordmark, and tagline on `#0F172A` so it stays crisp across both light and dark GitHub README themes.
- [icon.svg](./icon.svg): Square `64x64` vector mark showing orthogonal signal/infrastructure weft lines anchored by a `#0EA5E9` verification checkmark node. Works cleanly in monochrome (`currentColor` / `#0F172A` + `#F8FAFC`).

---

## 5. Namespace Availability Check (2026-12-09, Read-Only)

Verified non-destructively via HTTP `HEAD`/GET and DNS checks (zero domains registered, zero repositories or packages published):
- `https://github.com/gshnup/opsweft` → `HTTP 404` (available)
- `https://github.com/opsweft` → `HTTP 404` (available)
- `https://pypi.org/pypi/opsweft/json` → `HTTP 404` (available)
- `opsweft.dev`, `opsweft.io`, `opsweft.com` → NXDOMAIN / host unresolvable
