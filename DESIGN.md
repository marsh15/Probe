# Design

The visual system of Probe's standalone HTML report (`src/probe/report/`). Product truth lives in
[PRODUCT.md](PRODUCT.md).

## World

The report is a **safety data sheet** for an MCP server: a white sheet, numbered section bars, and
hazards announced on a label and stated against codes. Its order is the author's to-do list:
the label, then findings by severity, then checks with failures first.

## Rules

- **Red means a hazard was found.** Severity colour appears only on findings and on checks whose
  status is `fail` or `error`. A skipped or N/A check shows its severity in muted ink.
- **The accent marks things you can act on.** Blue (`--accent`) goes only on links, focus,
  selection, and control hover states.
- **Grade and coverage share one scale.** They sit side by side at the same size at every width.
- **Every colour has a label.** Severity diamonds sit beside their word, and status is written
  out (FAIL, PASS, SKIPPED).
- **Server text is evidence.** It is rendered escaped, in mono `pre` wells, under "verbatim from
  the server".

## Tokens (`static/style.css`)

| Role | Light | Dark |
| --- | --- | --- |
| Sheet / ink / muted | `#FFFFFF` / `#111315` / `#5B6168` | `#0F1113` / `#ECEDEE` / `#A0A6AD` |
| Rule / strong rule / well | `#DCDFE2` / `#C4C8CD` / `#F4F5F6` | `#272B30` / `#3A3F45` / `#171A1D` |
| Section bar | `#111315` on white | `#24282D`, number box inverted |
| Accent (actionable only) | `#0A4FD6` | `#8AB0FF` |
| Critical / high / medium / low / info | `#A3001B` `#C8102E` `#9A5800` `#3E5B70` `#6A7078` | `#FF7A85` `#FF6B6B` `#F2B544` `#9DBBD0` `#A3A9B0` |
| Pass | `#1C6B3B` | `#5CC685` |

The theme follows `prefers-color-scheme`. The toggle sets `data-theme` and remembers the choice in
`localStorage` when the browser allows it.

## Type

- System stacks only, because the CSP forbids fonts: `"Helvetica Neue", Helvetica, Arial,
  system-ui` for text and `ui-monospace` for codes, ids, and evidence.
- Scale: 13 / 14 / 15 px for UI and body, 28–44 px (fluid) for the server name, and 64 px for
  grade and coverage (44 px on phones).
- Tabular numerals in every numeric column.

## Signature components

- **Section bar** `h2.bar`: a full-width ink bar with a square number box and a count on the
  right. Numbers match the sticky rail.
- **Hazard diamond** `.dia-<severity>`: a rotated square on a fixed ramp. Critical is solid 12 px,
  high is a 12 px heavy outline, medium is a 10 px amber fill, low is a 9 px outline, and info is
  an 8 px hairline.
- **Label** `.label.sig-<level>`: its border and signal strip take the colour of the worst severity
  found (ink when there are no findings). It holds grade, coverage, severity counts, the cap
  note, and the fine print.
- **Command block** `.cmd`: a dark strip holding the repro command and a Copy button that confirms
  "Copied" or "Copy failed".

## Layout and behaviour

- Max width 1280 px. A 184 px sticky numbered rail on the left marks the current section with
  `aria-current`. At 1040 px and below it becomes a sticky horizontal strip.
- Tables share one grammar: a 2 px ink top rule, hairline rows, and horizontal scroll inside
  `.table-wrap` only.
- Motion: one authored moment. A finding's body reveals with a short clip and fade on
  `cubic-bezier(.16,1,.3,1)`, and the chevron turns. Everything is off under
  `prefers-reduced-motion`.
- Without script, controls (theme, expand, filters, copy) are hidden and the rest of the page
  still works. Print opens every finding, drops the rail and controls, and keeps bars and
  diamonds in colour.
