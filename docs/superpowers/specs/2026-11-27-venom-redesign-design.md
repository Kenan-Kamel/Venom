# Venom Pipeline Redesign — Design Doc

**Date:** 2026-11-27
**Author:** Kenan Alghythee (CS 494)
**Status:** Draft — awaiting approval

## Intent

Venom finds real, previously-unreported bugs in C/C++ projects by combining 14+ static analyzers with LLM-assisted triage. The current pipeline collects alarms and ranks them, but can't answer "is this finding reachable from user input?" — that question is answered manually today. The redesign adds automated preprocessing (LLM agent + tree-sitter) so the pipeline can distinguish real attack-surface bugs from unreachable dead code issues.

### Why now

Presentation is Nov 30–Dec 2. Current findings (mruby NULL arithmetic, QuickJS double-fclose) are low-impact because the pipeline couldn't assess reachability. We need the pipeline to automatically surface only findings reachable from external input.

## Goals

1. **LLM preprocessing agent** classifies files, tags exports/entry points, identifies taint sources/sinks per target
2. **Tree-sitter call graph** builds cross-file interprocedural call graph from tagged core files
3. **Taint reachability scoring** traces data flow from entry points through call graph to findings
4. **5 real targets**: SQLite, Lua, TinyCC, binutils, mruby
5. **TUI upgrade**: findings browser with filtering, graph visualization, code viewer
6. **Web report**: unique design identity, not generic template
7. **Install all missing analyzers**: ikos, frama-c, smatch, goblint, saber-svf, CodeQL

## Non-goals

- Full symbolic execution or SMT-based verification
- Supporting languages other than C/C++
- Automated exploit generation
- Real-time analysis (batch pipeline is fine)

## Anti-goals

- Generic "every warning matters" output — if the pipeline can't prove reachability, the finding gets deprioritized, not promoted
- Over-engineering the call graph — tree-sitter + LLM is good enough; we don't need LLVM IR

## Approaches Considered

### A: Enhanced regex + LLM heuristics (selected for preprocessing)
Upgrade interface.py with LLM agent for file classification and API tagging. Agent reads project structure, README, build files, and classifies files + identifies exports. Heuristic + LLM hybrid.
- **Pro:** Fast, leverages Venom's existing agentic pattern, accurate for high-level structure
- **Con:** LLM cost per target (acceptable — runs once per target)

### B: Tree-sitter for call graph (selected for code analysis)
Use tree-sitter-c to parse source files, extract function definitions, call sites, and build cross-file call graph.
- **Pro:** Fast, accurate syntax parsing, no compile_commands needed, Python bindings available
- **Con:** No macro expansion, no type resolution (acceptable for call graph construction)

### C: libclang (rejected)
Full Clang AST parsing with types, macros, includes.
- **Pro:** Most accurate
- **Con:** Requires compile_commands.json per target, heavy setup, too slow for 5 targets in 3 days

### D: CodeQL (rejected for now)
Full interprocedural taint analysis via CodeQL.
- **Pro:** Best-in-class taint analysis
- **Con:** Not installed, heavyweight database build, proprietary query language learning curve

## Design

### Phase 1: Preprocessing (new module: `venom/preprocess.py`)

#### 1a. LLM Preprocessing Agent

Standard prompt template, filled per target. Agent gets tools:
- `read_file(path)` — read any file in the target repo
- `list_directory(path)` — list files/dirs
- `search_code(pattern)` — grep across the repo
- `read_build_system()` — read Makefile/CMakeLists/configure
- `submit_classification(result_json)` — output structured result

Agent outputs JSON schema:

```json
{
  "project_name": "sqlite",
  "file_classification": {
    "src/sqlite3.c": "core",
    "test/fuzz.c": "test",
    "tool/mksqlite3c.tcl": "build"
  },
  "export_pattern": "SQLITE_API",
  "entry_points": [
    {"function": "sqlite3_open", "file": "src/main.c", "type": "api"},
    {"function": "sqlite3_exec", "file": "src/legacy.c", "type": "api"}
  ],
  "taint_sources": [
    {"function": "sqlite3_bind_text", "param": 2, "type": "user_data"},
    {"function": "sqlite3VdbeExec", "type": "bytecode_input"}
  ],
  "taint_sinks": [
    {"function": "sqlite3DbMallocRawNN", "param": 1, "type": "alloc_size"},
    {"function": "memcpy", "param": 2, "type": "copy_length"}
  ],
  "modules": [
    {"name": "parser", "files": ["src/parse.y", "src/tokenize.c"], "purpose": "SQL parsing"},
    {"name": "vdbe", "files": ["src/vdbe.c", "src/vdbeaux.c"], "purpose": "Virtual machine"}
  ]
}
```

Cached per target+commit — rerun only when target changes.

#### 1b. File Classification Heuristics (fast path, before LLM)

Before the LLM agent, quick heuristics pre-classify obvious cases:
- Files in `test/`, `tests/`, `t/`, `spec/` → test
- Files in `examples/`, `sample/`, `demo/` → example
- `Makefile`, `CMakeLists.txt`, `configure.ac`, `*.mk` → build
- `README*`, `CHANGELOG*`, `LICENSE*`, `*.md` → docs
- Everything else → candidate for core (LLM refines)

This reduces what the LLM needs to analyze.

### Phase 2: Call Graph (upgrade `venom/interface.py`)

#### 2a. Tree-sitter parsing

```python
import tree_sitter_c as tsc
# Parse each core-classified .c/.h file
# Extract: function_definitions, function_calls, #include directives
# Build: cross-file call graph as adjacency list
```

#### 2b. Include graph

Parse `#include "..."` directives to build file dependency graph. Feed into `EvidenceGraph.file_deps` (exists but never populated).

#### 2c. Taint propagation

Using the call graph + LLM-tagged entry points/sources/sinks:
1. Mark entry point functions as "tainted"
2. BFS/DFS through call graph — functions called by tainted functions inherit taint
3. For each finding, check: is the finding's function reachable from a tainted entry point?
4. Taint score = 1.0 if reachable, 0.0 if not (simple binary for now, can refine later)

### Phase 3: Ranking (upgrade `venom/ranking.py`)

Current composite: `0.30×corroboration + 0.25×severity + 0.25×taint + 0.20×centrality`

Taint component changes from "does this function call a source/sink?" to "is this function reachable from a tainted entry point via the call graph?"

Centrality (PageRank) is now seeded on LLM-identified entry points instead of generic `main()`.

### Phase 4: TUI (upgrade `venom/tui.py`)

Add to existing curses TUI:
- **Findings browser**: sortable table of ranked findings (score, file, line, CWE, analyzers, taint status)
- **Detail view**: code snippet with highlighted finding, analyzer messages, call path from entry point
- **Graph view**: ASCII-art call graph showing path from entry point → finding function
- **Filter bar**: by severity, CWE, analyzer, taint reachability, file
- **Keyboard navigation**: vim-style (j/k scroll, enter to drill in, q to go back)

### Phase 5: Web Report (upgrade `venom/report.py` + new HTML)

Custom-designed HTML report with Venom's own visual identity:
- Dark theme, monospace-forward design
- Findings table with inline expandable details
- Interactive evidence graph (D3.js or vis.js force-directed graph)
- File heatmap showing finding density
- Tool intersection matrix
- Filtering and search

### Phase 6: Analyzer Installation

Install missing: ikos, frama-c, smatch, goblint, saber-svf, CodeQL.
Update `scripts/install-tools.sh` with working commands.

## Targets

| # | Project | Git URL | Focus |
|---|---------|---------|-------|
| 1 | SQLite | https://github.com/sqlite/sqlite | SQL parsing, VDBE, memory management |
| 2 | Lua | https://github.com/lua/lua | VM, parser, string/table ops |
| 3 | TinyCC | https://repo.or.cz/tinycc.git | Codegen, preprocessor, parser |
| 4 | binutils | git://sourceware.org/git/binutils-gdb.git | objdump, readelf, BFD library |
| 5 | mruby | https://github.com/mruby/mruby | String ops, VM, GC |

## Builder's Notes

- tree-sitter-c is available via pip: `pip install tree-sitter-c tree-sitter`
- Preprocessing agent uses same Anthropic API as triage (already a dependency)
- TUI is curses — no new deps needed
- Web report: D3.js from CDN, everything else inline
- Call graph is stored as `{func_name: {file, line, callees: [func_name], callers: [func_name]}}`
- Preprocessing JSON cached at `~/.venom/preprocess/<project>-<commit>.json`
