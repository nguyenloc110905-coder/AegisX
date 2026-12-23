# AegisX Academic Report Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a new, editable Vietnamese DOCX report and matching PDF for AegisX that follows the Surf reference's visual structure and accurately documents the current code, tests, measurements, and limitations.

**Architecture:** Keep report prose in small Markdown source files, formatting and pagination logic in a dedicated `python-docx` builder, and claim provenance in a separate evidence catalog. Generate a first-pass DOCX/PDF, derive page locations for the static contents and lists, generate a second pass, then run structural and full-page visual QA before copying final artifacts to stable output paths.

**Tech Stack:** Bundled Python 3 runtime, `python-docx`, OOXML helpers, Poppler, bundled LibreOffice through the documents skill renderer, Markdown source files, existing AegisX diagrams and validation data.

**Spec:** `docs/superpowers/specs/2026-11-30-aegisx-report-design.md`

## Global Constraints

- Report title: `XÂY DỰNG HỆ THỐNG PHÁT HIỆN HÀNH VI TRÊN LINUX - AEGISX`.
- Course: `PROJECT_1`; author: Nguyễn Lộc; MSSV: 6451071043; class: CQ.64.CNTT; advisor: ThS. Phạm Quốc Khánh.
- Cover date: `Tp. Hồ Chí Minh, năm 2026`.
- Visual authority: `/home/nguyenloc/Downloads/6451071043_6451071032_6451071015_6451071066_6451071020_BaoCaoSurf.pdf`.
- Preserve the reference's two covers, logo placement, front-matter order, four-chapter structure, typography, margins, alignment, page-number conventions, contents and list presentation.
- Measure and reproduce the reference's exact font family, every font size, page margins, line spacing, paragraph spacing, alignment, cover block coordinates, and logo size; visual approximation without measurement is not acceptable.
- Reuse the exact school logo shown in the reference, preserving its colors and aspect ratio; do not redraw or AI-generate the logo.
- Technical diagrams may be redrawn when needed to match current architecture, but their placement, maximum width, caption style, and surrounding spacing must follow the reference.
- Target 50-60 total pages; allow 70-80 pages only for substantive technical content, tables, figures, and evidence; never pad with repetition.
- Current code and schemas outrank tests; tests outrank validation documents; current docs outrank the old report.
- Do not claim complete antivirus, SIEM, EDR, ransomware coverage, universal malware detection, automatic blocking, or production-wide validation.
- Do not rerun privileged native eBPF, fanotify, or armed response actions on the active host; use dated retained evidence and state its environment.
- Do not modify product code or overwrite `docs/BaoCao-AegisX.docx` / `docs/BaoCao-AegisX.pdf` during construction.
- Use bundled document dependencies and bundled LibreOffice; do not install or use repo-local document dependencies.
- Preserve all unrelated dirty worktree changes; no push.

## Review Focus

- A stale old-report claim must be rejected when current code or newer validation disagrees; Task 1 checks claim provenance and freshness.
- A heading, figure, or table added after the first render must receive the correct page number in the second-pass static lists; Tasks 3 and 7 test pagination stability.
- Vietnamese diacritics, en dashes, code identifiers, and long URLs must render without missing glyphs or clipping; Tasks 2 and 7 inspect representative and complete renders.
- A large table or diagram must not cross margins, split its caption, or create an unexplained blank page; Tasks 3, 6, and 7 exercise layout guards.
- DOCX and PDF must come from the same final build and have matching page counts and visible content; Task 7 verifies hashes, counts, and rendered pages.

---

## Planned File Structure

- `docs/report-v2/README.md` - reproducible build and QA commands.
- `docs/report-v2/reference-style.md` - measured formatting contract distilled from the Surf PDF.
- `docs/report-v2/evidence-catalog.md` - every quantitative or capability claim and its source.
- `docs/report-v2/content/00-front-matter.md` - acknowledgements, abbreviations, work assignment, and fixed metadata.
- `docs/report-v2/content/01-chapter-1.md` - opening chapter prose.
- `docs/report-v2/content/02-chapter-2.md` - theory and technologies.
- `docs/report-v2/content/03-chapter-3.md` - architecture, mechanisms, and evidence.
- `docs/report-v2/content/04-chapter-4.md` - results, limitations, and future work.
- `docs/report-v2/content/05-references.md` - numbered bibliography using primary sources.
- `docs/report-v2/build_report.py` - source parser, DOCX construction, sections, styles, captions, fields, and two-pass list generation.
- `docs/report-v2/report_model.py` - typed block, figure, table, reference, and page-target records.
- `docs/report-v2/check_report.py` - structural checks for metadata, headings, lists, counts, fields, and page budget.
- `docs/report-v2/assets/` - revalidated or newly generated report-only diagrams and screenshots.
- `tmp/report-v2/` - disposable first-pass outputs, page PNGs, logs, and page map.
- `output/report/AegisX_PROJECT_1_NguyenLoc_6451071043.docx` - final editable report.
- `output/report/AegisX_PROJECT_1_NguyenLoc_6451071043.pdf` - PDF emitted from the final DOCX.

### Task 1: Freeze the Evidence and Claim Catalog

**Files:**
- Create: `docs/report-v2/evidence-catalog.md`
- Create: `docs/report-v2/README.md`
- Modify: `docs/superpowers/specs/2026-11-30-aegisx-report-design.md`

**Interfaces:**
- Consumes: current source under `apps/`, `components/`, `tools/`, migrations, tests, `docs/validation/`, and the approved spec.
- Produces: claim IDs in the form `CLM-###`, each with claim text, source path, evidence date/environment, allowed wording, and prohibited extrapolation.

- [ ] **Step 1: Inventory the implemented mechanisms from current source**

Record the collector paths, journal states, ingestion contract, default rules, risk/severity policy, correlation and Incident policy, scan/scan-watch behavior, response behavior, retention, and operator CLI with exact source paths.

- [ ] **Step 2: Inventory all quantitative evidence**

Record sample sizes, dates, host/kernel details, raw-data paths, pass counts, confidence intervals, and limitations from the current validation documents.

- [ ] **Step 3: Reconcile stale documentation**

For each conflict, mark the old wording rejected and point to the newer source; explicitly cover in-kernel argv replacing the old `/proc`-only limitation and the current `notify-only` scan-watch boundary.

- [ ] **Step 4: Validate the catalog mechanically**

Run: `rg -n '^## CLM-[0-9]{3}' docs/report-v2/evidence-catalog.md`

Expected: unique, sequential claim IDs with no duplicates.

- [ ] **Step 5: Commit the evidence foundation**

```bash
git add docs/report-v2/evidence-catalog.md docs/report-v2/README.md docs/superpowers/specs/2026-11-30-aegisx-report-design.md
git commit -m "docs(report): freeze AegisX evidence catalog"
```

### Task 2: Distill the Surf Formatting Contract

**Files:**
- Create: `docs/report-v2/reference-style.md`
- Create: `docs/report-v2/assets/utc-logo.png`

**Interfaces:**
- Consumes: the 97-page Surf PDF and its rendered representative pages.
- Produces: exact A4 geometry, margins, font family/sizes, line spacing, paragraph spacing, cover coordinates, heading hierarchy, front/body numbering rules, caption/table styles, and logo dimensions used by Task 3.

- [ ] **Step 1: Measure the reference**

Inspect both covers, acknowledgement, advisor comment, contents, figure/table/abbreviation lists, work assignment, first page of each chapter, a table-heavy page, a figure-heavy page, and references.

- [ ] **Step 2: Write the formatting contract**

Record all measurements in `reference-style.md`; require measured values for typography, margins, spacing, cover block placement, and logo geometry. Do not accept visual approximations for these fields.

- [ ] **Step 3: Verify the logo asset**

Compare the extracted/reused logo against the reference cover at original resolution; require correct colors, aspect ratio, and no transparent-edge clipping.

- [ ] **Step 4: Commit the style contract**

```bash
git add docs/report-v2/reference-style.md docs/report-v2/assets/utc-logo.png
git commit -m "docs(report): distill Surf formatting contract"
```

### Task 3: Build and Test the Document Skeleton

**Files:**
- Create: `docs/report-v2/report_model.py`
- Create: `docs/report-v2/build_report.py`
- Create: `docs/report-v2/check_report.py`
- Create: `docs/report-v2/content/00-front-matter.md`
- Create: `docs/report-v2/content/01-chapter-1.md`
- Create: `docs/report-v2/content/02-chapter-2.md`
- Create: `docs/report-v2/content/03-chapter-3.md`
- Create: `docs/report-v2/content/04-chapter-4.md`
- Create: `docs/report-v2/content/05-references.md`

**Interfaces:**
- Consumes: `reference-style.md`, fixed metadata, Markdown blocks, figure/table directives, optional first-pass page map.
- Produces: `build_report.build(output_docx: Path, page_map: Mapping[str, int] | None) -> BuildManifest` and `check_report.check(docx_path: Path, pdf_path: Path | None) -> CheckReport`.

- [ ] **Step 1: Add parser and model checks**

Test headings, paragraphs, bullets, tables, figure directives, explicit page breaks, unique target IDs, and Vietnamese text preservation using a small fixture document.

- [ ] **Step 2: Run the checks before implementation**

Run: bundled Python with `docs/report-v2/check_report.py --self-test`

Expected: FAIL because the parser/build interfaces do not yet exist.

- [ ] **Step 3: Implement the bounded source parser and report model**

Support only the constructs used by the report; reject unknown directives and duplicate IDs with a clear error.

- [ ] **Step 4: Implement A4 sections and the reference styles**

Implement separate front-matter and body sections, Roman and Arabic page numbering, heading keep rules, caption keep-with-next/previous rules, table header repetition, fixed widths, and image scaling within margins.

- [ ] **Step 5: Implement the two covers and front-matter skeleton**

Assert the exact course, title, author, class, advisor, and 2026 date text in the generated DOCX XML.

- [ ] **Step 6: Render the skeleton with the bundled renderer**

Run: bundled Python `render_docx.py` on the skeleton with `--emit_pdf`.

Expected: all front-matter pages and one page per chapter render with no clipping, glyph loss, or unintended blank pages.

- [ ] **Step 7: Commit the reproducible skeleton**

```bash
git add docs/report-v2/report_model.py docs/report-v2/build_report.py docs/report-v2/check_report.py docs/report-v2/content
git commit -m "docs(report): build reproducible report skeleton"
```

### Task 4: Write Chapters 1 and 2 with Primary Sources

**Files:**
- Modify: `docs/report-v2/content/01-chapter-1.md`
- Modify: `docs/report-v2/content/02-chapter-2.md`
- Modify: `docs/report-v2/content/05-references.md`
- Modify: `docs/report-v2/evidence-catalog.md`

**Interfaces:**
- Consumes: approved outline, evidence catalog, and primary documentation for Linux/eBPF/libbpf/MITRE/FastAPI/PostgreSQL/systemd/fanotify/statistics.
- Produces: complete Chapter 1 and Chapter 2 with numbered citations that resolve in the bibliography.

- [ ] **Step 1: Write Chapter 1**

Cover motivation, objectives, research purpose, object, scope, method, practical value, report structure, and chapter conclusion without making implementation claims unsupported by the catalog.

- [ ] **Step 2: Write Chapter 2**

Explain `/proc`, eBPF lifecycle telemetry, in-kernel argv, deterministic rules, evidence/risk semantics, correlation/Incident concepts, scanning, technologies, related systems, and Wilson intervals.

- [ ] **Step 3: Validate citations and terminology**

Require every citation marker to resolve, every acronym to appear in the abbreviation list, and every English technical term to be introduced once in Vietnamese context.

- [ ] **Step 4: Render and inspect Chapters 1-2**

Expected: correct hierarchy, no orphan headings, no broken URLs, readable equations/intervals, and cumulative page count consistent with the 50-80 total-page budget.

- [ ] **Step 5: Commit Chapters 1-2**

```bash
git add docs/report-v2/content/01-chapter-1.md docs/report-v2/content/02-chapter-2.md docs/report-v2/content/05-references.md docs/report-v2/evidence-catalog.md
git commit -m "docs(report): write foundations and theory chapters"
```

### Task 5: Write Chapter 3 from Code and Retained Evidence

**Files:**
- Modify: `docs/report-v2/content/03-chapter-3.md`
- Modify: `docs/report-v2/evidence-catalog.md`
- Create/Modify: `docs/report-v2/assets/*`

**Interfaces:**
- Consumes: claim IDs, current code, tests, migrations, raw validation data, and diagram sources.
- Produces: the complete implementation and experimental chapter; every quantitative paragraph references at least one claim ID during authoring, with claim IDs removed from final visible prose.

- [ ] **Step 1: Write the problem, requirements, and architecture sections**

Describe endpoint-agent-backend-storage-operator boundaries, polling and eBPF paths, journal-before-send, Event normalization/ingestion, consent, and capabilities.

- [ ] **Step 2: Write the detection-engine and rule-family sections**

Cover actual default rules, bounded command parsing, evidence requirements, score/severity semantics, and false-positive controls; do not imply command success or malware verdicts.

- [ ] **Step 3: Write correlation and Incident sections**

Explain lineage identity, candidate grouping/confidence, strong-command policy, advisory locking, evidence attachment, status/disposition, and savepoint failure behavior.

- [ ] **Step 4: Write kernel-argv and `/proc` comparison sections**

Explain the failed userspace timing hypothesis, the kernel implementation, ABI/data bounds, end-to-end path, 1000/1000 capture result, 80/80 detection result, and single-host limits.

- [ ] **Step 5: Write scan, scan-watch, response, retention, and CLI sections**

State `notify-only`, dry-run defaults, explicit arm/confirmation boundaries, protected ancestry, thaw/audit, evidence retention, and UUID traceability.

- [ ] **Step 6: Write the test and measurement section**

Separate unit/offline checks, PostgreSQL integration, retained native evidence, sample sizes, confidence intervals, observed false positives, known noisy rules, and conclusions that remain unproven.

- [ ] **Step 7: Generate or revalidate all Chapter 3 figures**

Require sharp PNG/SVG output, human-readable labels, exact captions, no stale architecture statements, and no secret-bearing screenshot content.

- [ ] **Step 8: Render and inspect Chapter 3**

Expected: tables fit margins, captions stay with figures/tables, screenshots remain legible, and Chapter 3 occupies roughly 25-40 substantive pages without filler.

- [ ] **Step 9: Commit Chapter 3**

```bash
git add docs/report-v2/content/03-chapter-3.md docs/report-v2/evidence-catalog.md docs/report-v2/assets
git commit -m "docs(report): document AegisX design and evidence"
```

### Task 6: Write Conclusions and Complete Front Matter

**Files:**
- Modify: `docs/report-v2/content/00-front-matter.md`
- Modify: `docs/report-v2/content/04-chapter-4.md`
- Modify: `docs/report-v2/content/05-references.md`

**Interfaces:**
- Consumes: completed chapters, figures, tables, abbreviation inventory, and claim catalog.
- Produces: final acknowledgements, abbreviation list, one-person work assignment, results, limitations, future work, and complete bibliography.

- [ ] **Step 1: Write Chapter 4 from proven Chapter 3 results**

Separate theoretical results, experimental results, limitations, and future directions; do not introduce new claims here.

- [ ] **Step 2: Complete front matter**

Use singular student voice, only ThS. Phạm Quốc Khánh as advisor, a one-row assignment table, and abbreviation entries actually used in the body.

- [ ] **Step 3: Complete and normalize the bibliography**

Use one consistent numbered style, primary sources, access dates only where appropriate, and no raw tool tokens or placeholder references.

- [ ] **Step 4: Render and inspect the full prose build**

Expected: 50-80 total pages, balanced chapter sizes, and no padding or unexplained empty areas.

- [ ] **Step 5: Commit the complete manuscript**

```bash
git add docs/report-v2/content/00-front-matter.md docs/report-v2/content/04-chapter-4.md docs/report-v2/content/05-references.md
git commit -m "docs(report): complete conclusions and front matter"
```

### Task 7: Generate Static Lists and Perform Final QA

**Files:**
- Modify: `docs/report-v2/build_report.py`
- Modify: `docs/report-v2/check_report.py`
- Create: `output/report/AegisX_PROJECT_1_NguyenLoc_6451071043.docx`
- Create: `output/report/AegisX_PROJECT_1_NguyenLoc_6451071043.pdf`

**Interfaces:**
- Consumes: complete manuscript and first-pass page map.
- Produces: final DOCX/PDF pair plus passing structural and visual QA; temporary renders remain under `tmp/report-v2/` only.

- [ ] **Step 1: Generate the first-pass DOCX and PDF**

Render with the canonical documents-skill renderer and extract target page locations from the emitted PDF.

- [ ] **Step 2: Generate the second-pass static contents and lists**

Populate the table of contents, list of figures, and list of tables with detected page numbers; regenerate the DOCX and PDF.

- [ ] **Step 3: Check pagination stability**

Re-extract target pages from the second-pass PDF and require exact equality with the embedded page map; iterate only if any target moved.

- [ ] **Step 4: Run structural checks**

Check fixed metadata, two covers, section/page numbering, heading sequence, unique captions, resolved references, table header repetition, image alt text, matching DOCX/PDF page counts, and total page count of 50-80.

- [ ] **Step 5: Inspect every rendered page at 100 percent**

Reject clipping, overlap, missing glyphs, broken tables, fuzzy diagrams, split captions, orphan headings, accidental blank pages, exposed secrets, and formatting drift from the Surf reference.

- [ ] **Step 6: Inspect content accuracy**

Trace every quantitative claim back to `evidence-catalog.md`; spot-check every mechanism against current source and remove all internal claim IDs from visible report text.

- [ ] **Step 7: Verify final artifacts**

Run: `pdfinfo output/report/AegisX_PROJECT_1_NguyenLoc_6451071043.pdf`

Expected: A4, 50-80 pages, non-empty metadata-safe PDF. Reopen the DOCX with the structural checker and rerender it once more to prove reproducibility.

- [ ] **Step 8: Commit only source and final deliverables**

```bash
git add docs/report-v2 output/report/AegisX_PROJECT_1_NguyenLoc_6451071043.docx output/report/AegisX_PROJECT_1_NguyenLoc_6451071043.pdf
git commit -m "docs(report): deliver final AegisX PROJECT_1 report"
```

Do not add `tmp/report-v2/`, page PNGs, renderer profiles, logs, or user lock files.
