---
name: document-and-layout-audit
description: "Audits Unicode/OpenType shaping, PDF/font safety, rich-text undo, and OOXML/calc-DAG fidelity. Use on doc, PDF, font, or sheet code. Skip plain CRUD."
---

# Typography, Layout, PDF/Font & Office Document Audit

Verify Unicode/OpenType shaping pipelines, font/PDF structural soundness, $O(\log N)$ rich-text tree and pagination invariants, and OOXML/ODF/calc-DAG + visual raster fidelity against `.agents/rules/document-typography-and-layout.md`.

Read [./references/ooxml-pdf-and-shaping-checks.md](./references/ooxml-pdf-and-shaping-checks.md) for the concrete failure-mode matrix across shaping/BiDi, PDF `ToUnicode`/incremental `xref`, `DOCX` redlines, `PPTX` Morph/bounds, and `XLSX` calc-DAG tie-out gates.

## Skip
Skip plain JSON/REST CRUD, CLI text logging, or standard HTML forms that do not implement text shaping/measuring, font/PDF parsing or generation, rich-text editors/pagination, or `DOCX`/`PPTX`/`XLSX`/`ODF` manipulation.

## Ground Rules
- **Schema + Raster Dual Gate:** XML/PDF validity alone never suffices—every document, slide, sheet, or PDF generator diff must pass both structural validation (baseline-diffed XSD / `qpdf --check` / recalc `0` errors) and rendered PNG page-raster visual inspection.
- **Quote-First & Zero-Findings Permission:** Cite exact `file:line` traces and tool outputs for every defect; issue `PASS` directly when all shaping, PDF, undo, calc-DAG, and raster gates succeed.

## Audit Steps

1. **Text Shaping, BiDi & Cluster Integrity:**
   - Block 1:1 `char -> glyph` indexing, mid-cluster UTF-8/UTF-16 slicing, unshaped `advanceWidth` summation, or UAX #9 BiDi visual reordering applied *before* UAX #14 line breaking.
   - Confirm monotonic cluster maps, preserved RTL cursive joining across compatible spans, `U+200C` (`ZWNJ`) fidelity, and UAX #29/ligature caret placement.
2. **Font Tables, PDF Extraction, Parser Bounds & Signatures:**
   - Verify `glyf` (CW) vs. `CFF` (CCW) contour winding, `fvar`/`gvar` master compatibility, subset `/ToUnicode` CMap + `PDF/UA` tag emission, and non-ASCII glyph coverage checks (no silent Type1 drops).
   - Confirm PDF parsers cap object-graph cycles and `/FlateDecode` expansion ratios, signed PDF edits append incremental `xref` trailers, and form overlays pass AcroForm + vector `/Rect` + raster AABB checks.
3. **Rich-Text Sum-Trees, Pagination Termination & Invertible Undo:**
   - Verify $O(\log N)$ Rope/Piece-Table multi-metric indexing, guaranteed emergency split termination in pagination loops, and property-tested `apply(inverse(op, s), apply(op, s)) == s` with biased persistent `Anchor` IDs.
4. **OOXML/ODF XML Integrity, Calc-DAGs & Visual Raster Inspection:**
   - Reject raw-XML regex edits or `data_only=True` formula-destroying saves; check `DOCX` run coalescing, `xml:space="preserve"`, integer DXA/EMU units, and `reject_changes(doc') == baseline`; check `PPTX` `16:9` bounds, `>= 14 pt` / `>= 10 pt` fonts, Morph `cNvPr` names, `<p:timing>` cleanup, and zero placeholders; check `XLSX` `#CYCLE!` / dynamic `INDIRECT`/`OFFSET` DAGs, `_xlfn.` live `<f>` formulas, and `tie_out == 0` rows.
   - Run baseline-diffed XSD/OPC validation, headless LibreOffice recalculation + PDF export (`0` `#REF!`/`#NAME?`/`#VALUE!`/`#N/A`), `pdftotext` extraction, and `pdftoppm` PNG visual inspection on every modified page/slide/sheet.

## Verdict
Issue **`PASS — Typography, PDF & Document Invariants Verified`** citing schema, text-extraction, recalc, and raster artifacts, or **`BLOCKED`** citing the exact shaping, PDF, pagination, or OOXML defect (`file:line`).
