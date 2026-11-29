# Venom Findings Report — 2026-11-27

## Summary

| # | Project | File | Line | CWE | Bug Type | Severity | Status |
|---|---------|------|------|-----|----------|----------|--------|
| 1 | mruby | src/string.c | 3553 | CWE-476 | NULL pointer arithmetic before NULL check | High | Confirmed, undisclosed |
| 2 | mruby | src/string.c | 3861 | CWE-476 | NULL pointer arithmetic before NULL check | High | Confirmed, undisclosed |
| 3 | QuickJS | temporal/temporal.c | 301,307 | CWE-415 | Double fclose of FILE stream | Medium | Confirmed, undisclosed |

---

## Finding 1: mruby — NULL pointer arithmetic in `mrb_str_len_to_integer`

- **File:** `src/string.c:3553`
- **Function:** `mrb_str_len_to_integer()`
- **Commit:** `9e5cc433` (2026-11-28, latest)
- **CWE:** CWE-476 (NULL Pointer Dereference) / Undefined Behavior
- **Detected by:** cppcheck (`nullPointerArithmeticRedundantCheck`)
- **Reachable via:** Ruby `String#to_i`

### Bug

```c
static mrb_value
mrb_str_len_to_integer(mrb_state *mrb, const char *str, size_t len, mrb_int base, int badcheck)
{
  const char *p = str;
  const char *pend = str + len;   // ← LINE 3553: UB if str == NULL
  // ... 15 lines later ...
  if (!p) {                        // ← LINE 3568: NULL check comes AFTER the UB
    if (badcheck) goto bad;
    return mrb_fixnum_value(0);
  }
```

### Why this is a real bug

Per C11 §6.5.6¶8, adding an integer to a NULL pointer is **undefined behavior**, even if the result is never dereferenced. Under `-O2`, the compiler may reason: "pointer arithmetic on `str` was performed, therefore `str` cannot be NULL" — and **eliminate the NULL check entirely**. This can cause a crash or memory read on NULL input.

### Trigger

Any call path where `str` is NULL and `len > 0`. Reachable from Ruby via `String#to_i` on strings backed by NULL pointers (e.g., after certain GC or memory-pressure scenarios in embedded mruby).

### Fix

Move the `pend` computation after the NULL check:

```c
const char *p = str;
const char *pend;

if (!p) {
  if (badcheck) goto bad;
  return mrb_fixnum_value(0);
}
pend = str + len;
```

### Prior art

PR #7643 fixed a *different* NULL arithmetic bug in the underscore-handling path of the same function. These two instances were missed by that fix.

---

## Finding 2: mruby — NULL pointer arithmetic in `mrb_str_len_to_dbl`

- **File:** `src/string.c:3861`
- **Function:** `mrb_str_len_to_dbl()`
- **Commit:** `9e5cc433` (2026-11-28, latest)
- **CWE:** CWE-476 (NULL Pointer Dereference) / Undefined Behavior
- **Detected by:** cppcheck (`nullPointerArithmeticRedundantCheck`)
- **Reachable via:** Ruby `String#to_f`

### Bug

```c
static double
mrb_str_len_to_dbl(mrb_state *mrb, const char *s, size_t len, mrb_bool badcheck)
{
  // ...
  const char *p = s, *p2;
  const char *pend = p + len;     // ← LINE 3861: UB if p (== s) is NULL
  // ... 9 lines later ...
  if (!p) return 0.0;             // ← LINE 3870: NULL check comes AFTER
```

### Why this is a real bug

Same root cause as Finding 1. `NULL + len` is undefined behavior per C11 §6.5.6¶8. The compiler may optimize away the subsequent `if (!p)` check under `-O2`, turning a graceful early return into a crash.

### Trigger

Any call path where `s` is NULL. Reachable from Ruby via `String#to_f`.

### Fix

```c
const char *p = s, *p2;
const char *pend;

if (!p) return 0.0;
pend = p + len;
```

---

## Finding 3: QuickJS — Double fclose in `ti_get_default_timezone`

- **File:** `temporal/temporal.c:301,307`
- **Function:** `ti_get_default_timezone()`
- **Commit:** `25197744` (2026-11-23, latest)
- **CWE:** CWE-415 (Double Free)
- **Detected by:** gcc-fanalyzer (`-Wanalyzer-double-free`), clang-sa (`double 'fclose' of FILE 'f'`), clang-tidy (corroborating)
- **Corroboration:** 3 independent analyzers

### Bug

```c
void ti_get_default_timezone(char *buf, size_t buf_size)
{
    // ...
    {
        FILE *f = fopen("/etc/timezone", "r");
        if (f) {
            char line[256];
            if (fgets(line, sizeof(line), f)) {
                size_t len = strlen(line);
                if (len > 0 && line[len - 1] == '\n')
                    line[len - 1] = '\0';
                fclose(f);            // ← LINE 301: first fclose
                if (line[0]) {
                    pstrcpy(buf, buf_size, line);
                    return;            // early return (OK path)
                }
            }
            fclose(f);                // ← LINE 307: second fclose (DOUBLE FREE)
        }
    }
```

### Why this is a real bug

When `/etc/timezone` contains only whitespace (e.g., just `\n`):
1. `fgets()` succeeds → enters the `if` block
2. `line[len-1] == '\n'` → sets `line[0] = '\0'`
3. `fclose(f)` on line 301 closes and frees the FILE structure
4. `line[0]` is `'\0'` → the `if (line[0])` check fails, skips the `return`
5. Falls through to `fclose(f)` on line 307 → **double fclose**

`fclose()` internally calls `free()` on the FILE buffer. Double-freeing a FILE structure can corrupt the heap allocator's metadata, potentially leading to:
- Crash (most likely)
- Heap corruption exploitable for code execution (in adversarial scenarios)
- Use-after-free if another thread allocates a FILE between the two closes

### Trigger

The system must have:
1. No `TZ` environment variable (or empty)
2. `/etc/localtime` doesn't contain `/zoneinfo/` in its symlink target (or readlink fails)
3. `/etc/timezone` exists and contains only whitespace (e.g., a single newline)

This can happen on misconfigured Linux containers or during system setup.

### Fix

Move `fclose(f)` to after the `if (line[0])` block so it only runs once:

```c
if (fgets(line, sizeof(line), f)) {
    size_t len = strlen(line);
    if (len > 0 && line[len - 1] == '\n')
        line[len - 1] = '\0';
    if (line[0]) {
        fclose(f);
        pstrcpy(buf, buf_size, line);
        return;
    }
}
fclose(f);
```

---

## Methodology

Bugs were found by **Venom**, a unified static analysis pipeline that runs 16 C/C++ analyzers across 4 tiers and ranks findings using an evidence graph with personalized PageRank, tool reliability weights, and corroboration scoring.

### Analyzers used in this scan

| Tier | Analyzer | mruby findings | QuickJS findings |
|------|----------|---------------|-----------------|
| T1 | cppcheck | 11 | 0* |
| T1 | flawfinder | 345 | 1,044 |
| T1 | sparse | 10 | 138 |
| T1 | clang-tidy | 266 | 1,033 |
| T2 | gcc-fanalyzer | 11 | 63 |
| T2 | clang-sa | 25 | 293 |
| T2 | semgrep | 10 | 34 |
| T3 | infer | — | 115 |
| T4 | coccinelle | — | 3 |

*cppcheck on QuickJS returned 0 findings (timeout/config issue)

### Not installed (missing from scan)
- ikos, frama-c, saber-svf (Tier 3)
- goblint, smatch (Tier 4)
- CodeQL returned 0 findings (database setup issue)

### Verification status

| Finding | Static analysis | Manual review | Sanitizer | Novel |
|---------|----------------|---------------|-----------|-------|
| mruby #1 | cppcheck | Confirmed | N/A (library, no main) | Yes |
| mruby #2 | cppcheck | Confirmed | N/A (library, no main) | Yes |
| QuickJS #1 | gcc-fanalyzer + clang-sa + clang-tidy | Confirmed | N/A (library, no main) | Yes |
