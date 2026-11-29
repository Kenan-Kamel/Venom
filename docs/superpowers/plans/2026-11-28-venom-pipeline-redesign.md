# Venom Pipeline Redesign Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add LLM preprocessing, tree-sitter call graph, taint reachability scoring, findings TUI, and custom web report to Venom.

**Architecture:** New preprocessing phase runs an LLM agent to classify files and tag exports/taint per target. Tree-sitter builds cross-file call graph from core files. BFS from entry points computes taint reachability. Rankings use real reachability instead of per-function heuristics. TUI adds a findings browser with vim navigation. Web report gets custom Venom identity.

**Tech Stack:** Python 3.10+, tree-sitter / tree-sitter-c, Anthropic API, curses

**Spec:** docs/superpowers/specs/2026-11-27-venom-redesign-design.md

## Global Constraints

- Zero required runtime dependencies (tree-sitter and anthropic are optional)
- Python >=3.10
- All new modules must degrade gracefully when optional deps are missing
- Preprocessing JSON cached at `~/.venom/preprocess/<project>-<commit>.json`

## Review Focus

1. Preprocessing agent prompt injection — target repos may contain adversarial comments; agent prompt must delimit code as data
2. Tree-sitter parse failures on preprocessor-heavy code — `#ifdef` blocks may confuse the parser; functions must still be extracted
3. Call graph cycles — BFS taint propagation must handle cycles without infinite loops (visited set)
4. TUI crash on small terminal — curses must handle MIN_LINES/MIN_COLS gracefully
5. Large target performance — binutils is 500K LOC; tree-sitter parsing and call graph must not OOM

---

### Task 1: Preprocessing Module — File Classification & LLM Agent

**Files:**
- Create: `venom/preprocess.py`
- Modify: `venom/cli.py:66-70` (add preprocessing phase before analyzers)
- Modify: `pyproject.toml:31` (add tree-sitter to optional deps)
- Test: `tests/test_preprocess.py`

**Interfaces:**
- Produces: `Preprocessor.classify_files(target_dir) -> dict` (file_classification map)
- Produces: `Preprocessor.run_agent(target_dir) -> PreprocessResult` (full structured JSON)
- Produces: `PreprocessResult.core_files -> list[str]`, `.entry_points -> list[dict]`, `.taint_sources -> list[dict]`, `.taint_sinks -> list[dict]`, `.export_pattern -> str`

### Task 2: Tree-sitter Call Graph

**Files:**
- Create: `venom/callgraph.py`
- Test: `tests/test_callgraph.py`

**Interfaces:**
- Consumes: `PreprocessResult.core_files`
- Produces: `CallGraph.build(files) -> None`, `.get_callers(func) -> set[str]`, `.get_callees(func) -> set[str]`, `.functions -> dict[str, FuncInfo]`, `.include_graph -> dict[str, set[str]]`

### Task 3: Taint Reachability in Ranking

**Files:**
- Modify: `venom/ranking.py` (replace `_taint_score` with BFS reachability)
- Modify: `venom/interface.py` (integrate CallGraph)
- Test: `tests/test_ranking.py`

**Interfaces:**
- Consumes: `CallGraph`, `PreprocessResult.entry_points`, `PreprocessResult.taint_sources`
- Produces: Updated `CandidateRanker.rank()` with real taint reachability scores

### Task 4: CLI Integration

**Files:**
- Modify: `venom/cli.py` (add Phase 0 preprocessing, pass results through pipeline)

### Task 5: TUI Findings Browser

**Files:**
- Modify: `venom/tui.py` (add findings browser screen, detail view, filters)

### Task 6: Web Report

**Files:**
- Create: `viewer/index.html` (replace static template with custom design)
- Modify: `venom/report.py` (add preprocessing data to HTML output)
