# ATTRIBUTION — `data/tool_flags/tool_flags.json`

**Purpose.** N79 argv plausibility uses this table as the *documented flag
complement* for the per-binary flag-set diff.

**Provenance.** Hand-curated from each tool's own `--help` output and from the
flags the product already emits in `tool_recipes.json` / `blazar_core/`. It is
not copied from a third-party dataset, so no upstream licence attaches. It is
an **interim** source: E6.6 (typed tool capability registry) is the intended
replacement.

**Why only a subset of binaries.** A binary absent from `flags` gets no flag
diff at all — the checker has no opinion rather than guessing. That is the
safe default: a false block costs more than the failure this fixes.

**`closed_flag_tools` is the hard-block tier.** Only add a name there if the
tool's CLI really is closed *and* its flag list here is exhaustive — an
unknown flag on a hard-block-tier tool is refused before execution. Everything
else, including free-form tools such as `curl` and `ffuf`, can only warn.

**Editing.** Add a flag to the list for its binary; keep the lists sorted.
Adding a closed-flag tool requires the complete flag list in the same change.
