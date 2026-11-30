# The method's added cost per CVE (D-090)

Made at 2026-11-26T03:28:20+08:00 by `python scripts/fresh_host.py cost`, from public records only (no label). A draw's analyses are the results the CodeQL runner's cache holds under the draw's own result keys (its pair tests' as its ladders record them, and its offer packs' on the reference database its offer names, as the runner keys them; nothing else in the cache is read) that were written inside the draw's window, from its start (when its offer made its first file) to the write of its manifest; each distinct key counts once. CodeQL eval is CodeQL's own evaluation time; wall runs from the compile's start to the result. A draw's time runs from its start to its manifest; it also holds the compile-only checks, which leave no record, and the building of every arm of D-085's settings. The draws start no model run. The factoring of QLCoder's query is the method's one model call per CVE (one window, which the built-in and empty-slot settings share), counted once for both draws, with its CodeQL checks: QLCoder's query on both reference databases before the window and the factored query on both after it.

## The draws' CodeQL work

| CVE | Draw | Analyses | CodeQL eval (sum) | Wall (sum) | Longest analysis (wall) | Draw (start to manifest) | Model runs |
|---|---|---|---|---|---|---|---|
| CVE-2022-4583 | 1 | 8 | 29 s | 151 s | 34 s (CodeQL eval 3 s) | 372 s | 0 |
| CVE-2022-4583 | 2 | 8 | 17 s | 111 s | 30 s (CodeQL eval 2 s) | 262 s | 0 |
| CVE-2022-21675 | 1 | 8 | 26 s | 146 s | 34 s (CodeQL eval 3 s) | 368 s | 0 |
| CVE-2022-21675 | 2 | 8 | 15 s | 111 s | 31 s (CodeQL eval 2 s) | 265 s | 0 |
| CVE-2022-39367 | 1 | 8 | 39 s | 163 s | 39 s (CodeQL eval 10 s) | 377 s | 0 |
| CVE-2022-39367 | 2 | 8 | 25 s | 112 s | 31 s (CodeQL eval 3 s) | 287 s | 0 |
| CVE-2025-14311 | 1 | 8 | 179 s | 285 s | 66 s (CodeQL eval 37 s) | 643 s | 0 |
| CVE-2025-14311 | 2 | 8 | 664 s | 764 s | 211 s (CodeQL eval 182 s) | 1026 s | 0 |
| CVE-2026-23907 | 1 | 8 | 64 s | 156 s | 46 s (CodeQL eval 19 s) | 343 s | 0 |
| CVE-2026-23907 | 2 | 8 | 27 s | 114 s | 31 s (CodeQL eval 4 s) | 285 s | 0 |

## Beside them: the factoring and QLCoder's synthesis

| CVE | Factoring: model window | Factoring: CodeQL checks | Factoring: window and checks | QLCoder's synthesis |
|---|---|---|---|---|
| CVE-2022-4583 | accepted: 1 window, wall 296 s; 1 model invocation(s), 101,783 tokens | 4 analyses, CodeQL eval 13 s, wall 83 s | 380 s | 1 iteration(s), wall 265 s; 2 model invocation(s), 148,084 tokens |
| CVE-2022-21675 | accepted: 1 window, wall 297 s; 1 model invocation(s), 102,799 tokens | 4 analyses, CodeQL eval 11 s, wall 81 s | 378 s | 1 iteration(s), wall 263 s; 2 model invocation(s), 191,947 tokens |
| CVE-2022-39367 | accepted: 1 window, wall 305 s; 1 model invocation(s), 153,806 tokens | 4 analyses, CodeQL eval 19 s, wall 93 s | 398 s | 1 iteration(s), wall 189 s; 2 model invocation(s), 179,768 tokens |
| CVE-2025-14311 | accepted: 1 window, wall 300 s; 1 model invocation(s), 116,429 tokens | 4 analyses, CodeQL eval 150 s, wall 239 s | 539 s | 1 iteration(s), wall 280 s; 2 model invocation(s), 142,221 tokens |
| CVE-2026-23907 | accepted: 1 window, wall 292 s; 1 model invocation(s), 68,477 tokens | 4 analyses, CodeQL eval 27 s, wall 107 s | 399 s | 1 iteration(s), wall 354 s; 2 model invocation(s), 146,725 tokens |

## Edge cases in these records

- Lane runs (a lane's log gets its record, a list of its draws, once per run, as the run ends, and any stop or error as text): one complete run and nothing else for CVE-2022-4583; CVE-2022-21675; CVE-2022-39367; CVE-2025-14311; CVE-2026-23907; otherwise: none.
- Restarted draws (a lane run otherwise, or a result of the draw's own keys written after it could begin and before its start; such a draw's cost is a lower bound): none.
- Draws timed from a fallback start (no offer file): none.
- Results written within a second of a draw's start or manifest (counted only inside its window, by their sub-second write times): CVE-2022-4583 draw 1: a result 0.59 s before its manifest (counted); CVE-2022-4583 draw 2: a result 0.78 s before its manifest (counted); CVE-2022-21675 draw 1: a result 0.31 s before its manifest (counted); CVE-2022-21675 draw 2: a result 0.37 s before its manifest (counted); CVE-2022-21675 draw 2: a result 0.86 s before its start (not counted); CVE-2022-39367 draw 2: a result 0.59 s before its manifest (counted).
- Factorings not accepted: none; with QLCoder's query and the factored query keyed alike (fewer than four checks): none; with more than one model window: none; with results within a second of their start or record: CVE-2022-4583: a result 0.01 s before its record (counted); CVE-2022-21675: a result 0.01 s before its record (counted); CVE-2022-39367: a result 0.01 s before its record (counted); CVE-2025-14311: a result 0.17 s before its record (counted); CVE-2026-23907: a result 0.01 s before its record (counted).
