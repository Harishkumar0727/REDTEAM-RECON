# RED TEAM RECON — Black & Red Enterprise UI Theme Guidelines

**Brand Identity:** **RED TEAM** (`#EF4444`) **RECON** (`#F5F5F5`) — *Internal Attack Surface Intelligence & Reconnaissance Platform* (`Discover. Map. Analyze. Prioritize.`)

---

## 1. Visual Balance Rule (80 / 15 / 5)

- **80% Black & Charcoal Surfaces:** Obsidian canvas (`#090909`), near-black sidebar/topbar (`#111111`), charcoal cards/tables (`#151515`), elevated popovers/headers (`#1C1C1C`), subtle interactive hover states (`#242424`).
- **15% White & Neutral Gray Hierarchy:** Crisp primary headings and body text (`#F5F5F5`), secondary descriptions (`#A3A3A3`), muted captions and field labels (`#858585`), structured hairlines (`#303030`, `#242424`).
- **5% Signature Red Accents:** Reserved deliberately for brand emblem & wordmark, active navigation item (`#361010` + `#DC2626` indicator), primary CTA buttons (`#DC2626` / `#EF4444` hover / `#B91C1C` active), active tab underline (`#DC2626`), selected table rows (`#361010`), graph selection borders, AI icon/drawer links, and critical/failed security badges.

---

## 2. Centralized CSS Custom Properties (`frontend/src/styles/globals.css`)

```css
:root {
  /* Core backgrounds */
  --background: #090909;
  --sidebar: #111111;
  --surface: #151515;
  --surface-elevated: #1C1C1C;
  --surface-hover: #242424;
  --surface-selected: #361010;

  /* Borders */
  --border: #303030;
  --border-subtle: #242424;
  --border-active: #DC2626;

  /* Brand identity */
  --primary: #DC2626;
  --primary-hover: #EF4444;
  --primary-active: #B91C1C;
  --primary-light: #FF6666;
  --primary-muted: #361010;
  --primary-foreground: #FFFFFF;

  /* Typography */
  --text-primary: #F5F5F5;
  --text-secondary: #A3A3A3;
  --text-muted: #858585;

  /* Semantic colors */
  --success: #22C55E;
  --warning: #F59E0B;
  --danger: #EF4444;
  --info: #A3A3A3;
  --unknown: #737373;
}
```

Synchronized in Tailwind (`frontend/tailwind.config.ts`), runtime tokens (`frontend/src/config/constants.ts`), ECharts theme (`frontend/src/config/chartTheme.ts`), and formatters (`frontend/src/utils/formatters.ts`).

---

## 3. Semantic Security & Status Rules

| Semantic Category | Visual Token | Usage Rule |
| :--- | :--- | :--- |
| **Backend Connected (`Live`)** | `#22C55E` (`--success`) | Green badge only — red is **never** used for healthy connectivity. |
| **Awaiting Ingestion / Warning** | `#F59E0B` (`--warning`) | Amber prompt/metric indicator (`Unknown`, `Medium` severity/priority). |
| **Critical Finding / Priority** | `#DC2626` | Deep crimson severity badge, chart bar, matrix hotspot, and priority chip. |
| **High Finding / Failed Rule** | `#EF4444` (`--danger`) | Bright red severity badge, chart line/bar, and failed check icon. |
| **Low / Info / Unknown** | `#858585` / `#A3A3A3` / `#737373` | Visually neutral grayscale — distinct from passed checks (`#22C55E`) and critical/failed alerts. |
| **Clickable Entity Links (`AST-*`, `RPT-*`)** | `#FF6666` -> `#FFFFFF` | High-contrast accessible crimson link text on obsidian/charcoal backgrounds. |

---

## 4. Typography & Visual Guardrails

- **Primary Sans:** `Inter` (`16px` root, `26–28px` H1, `17–20px` section titles, `14–15px` body/tables).
- **Technical Mono:** `JetBrains Mono` (`.font-mono-tech`, `tabular-nums`) for IPv4 addresses, `AST-*`, `CVE-*`, `EVD-*`, rule IDs, and CLI commands.
- **Forbidden Decorative Elements:** Zero matrix rain, neon glow spam, blinking terminal widgets, heavy glassmorphism, or dark-on-black unreadable crimson text.
- **PDF Print Branding (`backend/app/services/pdf_generator.py`):** White paper pages, dark `#171717` body text, `#111111` table headers, `#DC2626` top rule & crimson **RED TEAM** / charcoal **RECON** header branding.
