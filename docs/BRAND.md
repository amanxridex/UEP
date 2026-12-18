# UEP Brand & Naming Guidelines (`BRAND.md`)

This document is the central reference for **UEP — Universal Execution Protocol** branding, naming consistency, and visual assets.

---

## 1. Official Identity

| Attribute | Official Value |
| --- | --- |
| **Full Name** | Universal Execution Protocol |
| **Abbreviation** | UEP |
| **Primary Tagline** | Simple for AI. Intelligent in execution. |
| **Extended Tagline** | Simple for AI. Intelligent in execution. Secure by design. |
| **Current Release** | `0.8.0-beta.1` (Experimental Developer Preview) |
| **Licence** | `MIT OR Apache-2.0` |
| **npm Organisation** | `ueprotocol` (`https://www.npmjs.com/org/ueprotocol`) |
| **npm Package Namespace** | `@ueprotocol` (`sdk`, `provider`, `runtime`, `host`, `cli`, `conformance`) |

---

## 2. Brand Assets (`assets/brand/`)

| Asset | Purpose | Background / Mode |
| --- | --- | --- |
| [`assets/brand/uep-banner-gold.jpg`](../assets/brand/uep-banner-gold.jpg) | Official primary amber/gold hero banner | Full-bleed gradient |
| [`assets/brand/uep-logo-dark.png`](../assets/brand/uep-logo-dark.png) | Original supplied transparent white wordmark + emblem | Dark backgrounds |
| [`assets/brand/uep-logo-dark-tight.png`](../assets/brand/uep-logo-dark-tight.png) | Tight-cropped transparent white wordmark + emblem (`606×756`) | GitHub Dark Mode (`prefers-color-scheme: dark`) |
| [`assets/brand/uep-logo-light-tight.png`](../assets/brand/uep-logo-light-tight.png) | Tight-cropped transparent `#0F172A` dark-ink wordmark + emblem (`606×756`) | GitHub Light Mode (`prefers-color-scheme: light`) |

---

## 3. Colour Palette & Usage Rules

- **Amber Gold:** `#F59E0B` / `#FACC15` (brand accent & hero gradients)
- **Deep Slate:** `#0F172A` (light-mode wordmark & technical diagram surfaces)
- **Pure White:** `#FFFFFF` (dark-mode wordmark)
- **Emerald / Verified:** `#10B981` (passing conformance / verified gates)

### Usage Guidelines
1. Always preserve the aspect ratio of the UEP wave-arc emblem and wordmark.
2. Maintain clearspace equal to at least the height of the `U` character around the mark.
3. Do not pair the white wordmark (`uep-logo-dark*.png`) with light backgrounds without `#gh-dark-mode-only` / `<picture>` media queries.
4. Do not imply external certification, third-party audit approval, or GA production status alongside `0.8.0-beta.1` experimental developer preview materials.
