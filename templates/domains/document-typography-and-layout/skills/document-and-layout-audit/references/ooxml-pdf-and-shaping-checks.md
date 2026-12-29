# Shaping, Font/PDF & OOXML (`DOCX`/`PPTX`/`XLSX`) Audit Checklist

Use with `document-and-layout-audit`.

## 1. Domain Failure-Mode & Verification Matrix

| Subsystem | High-Frequency Landmine | Required Invariant & Concrete Fix | Deterministic Verification Oracle |
| :--- | :--- | :--- | :--- |
| **Shaping & BiDi** | Summing per-char advances; running UAX #9 BiDi L2 *before* UAX #14 line wrapping; splitting Arabic spans per letter | UAX #29/#14 -> UAX #9 levels -> UAX #24 itemize -> `GSUB`/`GPOS` shape -> break lines -> **UAX #9 L2 reorder per broken line**; preserve cursive joining & `U+200C` (`ZWNJ`) | Differential HarfBuzz (`hb-shape`) glyph ID + cluster + advance parity across mixed RTL/LTR/Indic/emoji multi-line fixtures |
| **Fonts (`OTF`/`TTF`)** | Reversed contour winding (`glyf` vs. `CFF`); mismatched `gvar` master point counts; divergent `hhea`/`OS/2` metrics | `glyf` quadratic outer **CW** / `CFF` cubic outer **CCW**; identical contour order across `fvar` masters; aligned `Typo`/`Win`/`Hhea` vertical metrics | `ots-sanitize <font>` + `fonttools fontbakery check-universal` (`0` FAIL/ERROR) |
| **PDF Read/Write** | Subset fonts missing `/ToUnicode` (Mojibake copy/paste); Type1 Helvetica dropping CJK/diacritics; full rewrite breaking PKCS#7 signatures; cyclic `/Parent` or `/FlateDecode` bombs | Emit `/ToUnicode` CMap + `PDF/UA` tags; embed subset OpenType/CID fonts for non-WinAnsi; append **incremental `%%EOF` `xref`** on signed PDFs; enforce `(obj, gen)` visited set & stream byte budgets | `qpdf --check`, `pdftotext` round-trip diff, `pdfsig` signature verification, AcroForm `/AP` + `pdftoppm` cropped AABB overlap check |
| **Rich-Text & Layout** | $O(N)$ gap shifts on `100k+` char docs; infinite pagination loop on taller-than-page block; non-invertible split/mark undo | $O(\log N)$ Rope/Piece-Table Sum-Tree (`bytes`, `utf16`, `lines`, `height`); forced emergency block split past 1 full page; biased `(block_id, offset, Left\|Right)` anchors | Randomized OT/undo property test: `10,000` random split/join/mark ops satisfy `apply(inverse(op, s), apply(op, s)) == s` |
| **`DOCX` / `ODT`** | Regex over raw `document.xml`; fragmented `<w:r>` runs; dropped leading/trailing spaces; float DXA/EMU; broken redline revert | Namespace-preserving XML tree + `[Content_Types].xml`/`_rels` closure; coalesce runs first; `xml:space="preserve"`; integer **DXA (`1/20 pt`)** & **EMU (`914400/in`)**; unique `w:id` redlines | Baseline-diffed OOXML XSD validation + algebraic check `reject_all_changes(doc') == baseline` + `soffice` PNG page review |
| **`PPTX` / `ODP`** | Cloned slide retaining stale `<p:timing>` `spid` targets; renamed Morph shapes; `< 10 pt` unreadable labels; surviving template placeholders | Strip/rebind `<p:timing>` on cloned slides; preserve `p:cNvPr` `name="!!..."` across Morph pairs; enforce `16:9` EMU AABB bounds, WCAG contrast, `>= 14 pt` body / `>= 10 pt` labels, synced `<c:chart>` workbook | Slide XML placeholder/bounds scan (`0` `TODO`/`Lorem`/out-of-canvas shapes) + `soffice` -> `pdftoppm` per-slide PNG visual check |
| **`XLSX` / `ODS` & Calc** | Hardcoded Python totals instead of `<f>`; `openpyxl` `data_only=True` save wiping all formulas; missing `_xlfn.`; silent `#CYCLE!` or stale `INDIRECT`/`OFFSET` edges | Dirty-propagating topological calc-DAG (`#CYCLE!` detection + dynamic `INDIRECT`/`OFFSET` rewiring); live `<f>` with `_xlfn.` prefixes; separated `Input/Assump/Calc/Summary` tabs + **`tie_out == 0`** rows | Isolated headless LibreOffice recalc (`soffice --headless --convert-to xlsx/pdf`) + cell scan asserting `0` `#REF!`/`#NAME?`/`#VALUE!`/`#DIV/0!`/`#N/A`/`Err:` and all `abs(tie_out) == 0` |

## 2. Pre-Delivery Sign-Off Checklist

- [ ] **Per-line BiDi & grapheme/cluster safety:** UAX #9 L2 visual run reordering executes strictly *after* UAX #14 line breaking (never on full multi-line paragraphs); UTF-8/UTF-16 byte-to-glyph cluster maps stay monotonic; Arabic/Indic cursive joining and `U+200C` (`ZWNJ`) boundaries survive inline color/highlight span boundaries; carets divide ligatures via `GDEF` `LigCaretList` and delete by UAX #29 cluster.
- [ ] **Font tables & `/ToUnicode` archival PDF parity:** `glyf` contours wind clockwise outer / `CFF` contours wind counter-clockwise outer; `fvar`/`gvar` masters match point counts; subset fonts embed `/ToUnicode` CMaps + `PDF/UA` tags (`pdftotext` extracts 100% legible Unicode without `\uFFFD` or PUA garbage); non-ASCII scripts never fall back to unembedded Type1 base-14 fonts.
- [ ] **PDF parser bounds, incremental signatures & 3-layer form verification:** Indirect-object walks track `(obj_num, gen_num)` visited sets and cap `/FlateDecode` output bytes/ratios; edits to signed PDFs append incremental `%%EOF` `xref` sections without mutating signed `/ByteRange` offsets; filled AcroForms regenerate `/AP` appearance streams and pass cropped `pdftoppm` field-AABB overlap checks.
- [ ] **Piece-Table/Rope $O(\log N)$ scaling & invertible undo:** Edits index `{bytes, utf16_units, lines, layout_height}` without $O(N)$ buffer copies; Knuth-Plass / constraint pagination forces an emergency split on blocks taller than one page; randomized `apply(inverse(op, s), apply(op, s)) == s` property tests pass with persistent left/right-biased `Anchor` IDs.
- [ ] **`DOCX` / `ODT` XML & redline revert identity:** Adjacent same-style `<w:r>` runs are coalesced prior to search/replace; leading/trailing whitespace `<w:t>` nodes set `xml:space="preserve"`; widths/margins use integer DXA (`1/20 pt`) and drawings use integer EMU (`914400/in`) with matching `<w:tblGrid>` column sums; tracked changes (`<w:ins>`, `<w:del>`) carry unique `w:id`s and satisfy `reject_all_changes(doc') == baseline`.
- [ ] **`PPTX` / `ODP` geometry, Morph & cloned-slide hygiene:** Shapes fit inside `16:9` EMU canvas margins with verified WCAG foreground/background contrast (`>= 14 pt` body, `>= 10 pt` chart/caption text); Morph pairs preserve `p:cNvPr` `name="!!..."`; cloned slides strip stale `<p:timing>` animation targets; `<c:chart>` caches match embedded workbooks; `0` placeholder tokens remain.
- [ ] **`XLSX` / `ODS` calc-DAG & `tie_out == 0` reconciliation:** Formulas live in `<f>` XML nodes (with `_xlfn.` prefixes on modern functions; never `openpyxl` `data_only=True` saves); calc engine detects `#CYCLE!` and rewires dynamic `INDIRECT`/`OFFSET` edges; tabs separate `Inputs / Assumptions / Calculations / Summary` with cross-schedule `tie_out == 0` rows; headless LibreOffice recalc yields `0` `#REF!`/`#NAME?`/`#VALUE!`/`#DIV/0!`/`#N/A`/`#NUM!`/`Err:` cells.

## 3. Deterministic Verification Pipeline

```bash
# 1. Font & PDF structural, embedded-font/ToUnicode, text-extraction, and signature gates
ots-sanitize output.ttf && qpdf --check output.pdf
pdffonts output.pdf
pdftotext output.pdf - | head -n 40
pdfsig output.pdf  # when incrementally updating a digitally signed PDF

# 2. Isolated headless LibreOffice recalculation & PDF/PNG visual rasterization gate
soffice --headless -env:UserInstallation=file:///tmp/lo_audit_profile --convert-to pdf artifact.docx
pdftoppm -png -r 150 artifact.pdf page_raster

# 3. Spreadsheet headless recalculation & zero-error-token scan
soffice --headless -env:UserInstallation=file:///tmp/lo_calc_profile --convert-to pdf model.xlsx
pdftotext model.pdf - | grep -E '#REF!|#NAME\?|#VALUE!|#DIV/0!|#N/A|#NUM!|Err:' && exit 1 || true
```

- [ ] Every rendered `page_raster-*.png` inspected visually for clipped text, overlapping shapes, broken RTL/ligature shaping, missing chart series, widow/orphan stranding, and formula error tokens before issuing `PASS`.
