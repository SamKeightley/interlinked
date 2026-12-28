# Release Note Fragments (`release_notes/`)

Add one small Markdown file per PR here instead of editing [`RELEASE_NOTES.md`](../RELEASE_NOTES.md) directly, preventing merge conflicts across parallel branches and agents.

## Creating a Fragment

```bash
interlinked fragment new --target . --dir release_notes \
  --kind added --title "Short summary of the change"
```

Supported `--kind` values: `added`, `changed`, `fixed`, `security`, `removed`.

## Previewing & Rolling Up for a Release

```bash
# Preview the generated section without modifying files
interlinked fragment preview --target . --dir release_notes --heading "## vX.Y.Z"

# Roll fragments into RELEASE_NOTES.md at the <!-- interlinked:fragments --> marker
interlinked fragment rollup --target . --dir release_notes \
  --into RELEASE_NOTES.md --heading "## vX.Y.Z (YYYY-MM-DD)"
```

`README.md` inside this directory is ignored automatically by `fragment list`, `fragment preview`, and `fragment rollup`.
