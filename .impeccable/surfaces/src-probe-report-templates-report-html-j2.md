---
version: 1
slug: "src-probe-report-templates-report-html-j2"
primary_target: "src/probe/report/templates/report.html.j2"
related_targets: ["src/probe/report/static/style.css"]
---

# Surface brief: HTML scan report

Scope: `src/probe/report/templates/report.html.j2` with `static/style.css`, `static/report.js`, `svg_charts.py`, `html.py`. Mode: Operate (the reader completes a task: find what failed, understand it, reproduce it).

Audience: an MCP server author reading their own report beside editor and terminal; secondarily an evaluator checking grade, coverage, limits.

## Direction contract

THESIS: The report is a safety data sheet for an MCP server: numbered sections, hazard statements keyed to codes, the worst hazard announced on the label. It refuses the category default of a cream editorial page or a grey dashboard of cards with one accent.

OWN-WORLD: White sheet (ink-black in dark), black Helvetica-style system sans, mono for codes. Full-width numbered section bars in ink. Red belongs to hazard only: severity diamonds on a fixed size and weight ramp (critical solid red, high red outline, medium amber, low slate, info hollow grey). Hairline column grid shared by every table. The accent is reserved for actionable controls.

STORY: The author sees the label (grade beside coverage, worst severity, counts), then the findings ordered by severity with why, fix, and a copyable repro, then checks ranked failures first. They leave knowing what to fix and how to reproduce it, and they leave without mistaking the grade for a guarantee.

FIRST VIEWPORT: The top bar holds Probe and the server identity, then metadata and the theme toggle. Below it sits the label panel. Its border and signal strip take the worst-severity colour. Grade and coverage sit side by side at equal scale, with the cap note under them. A row of severity diamonds with counts and the family meters follow. A sticky numbered section rail runs on the left on desktop and becomes a top scroller on mobile.

FORM: Safety data sheet (GHS SDS), position 6 of 7 on the grounded list. seed:d5fa6ffc70f7f981. Raises: strict shared column grid (Crouwel specimen); accent only where something can be done (warm consumer app); hierarchy by a fixed size ramp (star atlas); order is navigation, with failures ranked first (gate board).

FINISH: unreviewed and undocumented is unfinished; this build ends with the finish review, the verdict, DESIGN.md, and every shipping raster carrying its provenance
