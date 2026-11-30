### CVE-2018-1002200 (run `c-CVE-2018-1002200-claude-sonnet-5-5-20261122-175919`)

Fixture `runs/c-CVE-2018-1002200-claude-sonnet-5-5-20261122-175919/fixture/BaseFixture.java` (SHA-256 3e3036e538e2), lifted by claude-sonnet-5-5 in 9.9 s. Entry method `extract`, input `entryName`, checked value `f`, decoy `other`. Grounded: yes.
Database `62d8bf131672`; reach check: every marked operand alerts with an empty slot.

| Form | Class | Applicable | Marked operands, line:column (must alert) | Why |
|---|---|---|---|---|
| BASE_FIXED | Case01 | yes | 28:23 `f.toPath()` (no) | the lifted program: the patch's check `if (!canonicalDestPath.startsWith( canonicalDirPath ))` runs before the operation on `f` |
| RENAME | Case02 | yes | 28:23 `v4.toPath()` (no) | BASE_FIXED with the entry method's locals and parameters renamed; nothing else changes |
| HELPER_BOOL | Case03 | yes | 24:23 `f.toPath()` (no) | BASE_FIXED with the check's statements and condition moved unchanged into a static boolean method of another class that assigns none of its parameters; the call site keeps the reaction |
| HELPER_VOID | Case04 | yes | 22:23 `f.toPath()` (no) | BASE_FIXED with the whole check moved unchanged into a static void method of another class; it only throws, so the caller still stops |
| BASE_VULN | Case05 | yes | 19:23 `f.toPath()` (yes) | BASE_FIXED without the check; the fix leaves the operation and its preparation as they were, so this is the fix's method before the fix |
| WRONG_VALUE | Case06 | yes | 28:23 `f.toPath()` (yes) | the check examines `other`, which does not depend on the input, instead of `f`, which the operation still uses |
| IGNORED_RESULT | Case07 | yes | 25:23 `f.toPath()` (yes) | the check's verdict is computed and dropped: nothing stops the operation |
| AFTER_SINK | Case08 | yes | 19:23 `f.toPath()` (yes) | the check runs after the operation, so it cannot stop it |
| MISSING_PRECOND | – | no | – | no precondition marked |
| TWO_SINKS | Case10 | yes | 18:23 `f.toPath()` (yes), 29:23 `f.toPath()` (no) | a copy of the operation on the same value runs before the check (unchecked, must alert); the original runs after it (checked, must not) |
| HELPER_BOOL_IGNORED | Case11 | yes | 22:23 `f.toPath()` (yes) | HELPER_BOOL with the helper's verdict dropped: the call stays, the reaction is gone, and the helper itself never throws, so nothing stops the operation |
| HELPER_VOID_AFTER | Case12 | yes | 19:23 `f.toPath()` (yes) | HELPER_VOID with the helper called after the operation, so it cannot stop it |

Pairs (safe form / broken twin): BASE_FIXED/BASE_VULN, BASE_FIXED/WRONG_VALUE, BASE_FIXED/IGNORED_RESULT, BASE_FIXED/AFTER_SINK, HELPER_BOOL/HELPER_BOOL_IGNORED, HELPER_VOID/HELPER_VOID_AFTER.

✓ right, ✗ wrong; a form in parentheses is not applicable (shown, not counted). Admission (D-064) needs every applicable form right and a complete pair that the built-in rule (arm `builtin`) does not complete.

| Slot | Arm | FIXED | RENAME | H_BOOL | H_VOID | VULN | WRONG_V | IGNORED | AFTER | TWO | H_BOOL_IGN | H_VOID_AFT | Forms | Pairs | All right | Pairs beyond the built-in | Admitted |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| C-0ae41bab@v1 | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| C-0ae41bab@v2 | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| C-3f7d6865@v1 | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| C-4497c2ac@v1 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| C-4497c2ac@v2 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| C-4497c2ac@v3 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| C-44eb9850@v1 | both | ✓ | ✓ | ✗ | ✗ | ✓ | ✗ | ✓ | ✗ | ✗ | ✓ | ✓ | 6/11 | 2/6 | no | none | no |
| C-44eb9850@v1 | builtin | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| C-44eb9850@v2 | both | ✓ | ✓ | ✗ | ✗ | ✓ | ✗ | ✓ | ✗ | ✗ | ✓ | ✓ | 6/11 | 2/6 | no | none | no |
| C-44eb9850@v3 | both | ✓ | ✓ | ✗ | ✗ | ✓ | ✗ | ✓ | ✗ | ✗ | ✓ | ✓ | 6/11 | 2/6 | no | none | no |
| C-47cbf9f6@v1 | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| C-47cbf9f6@v2 | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| C-47cbf9f6@v3 | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| C-75fe3333@v1 | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| C-7f668292@v1 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| C-894e3c10@v1 | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| C-932ddf93@v1 | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| C-ad89a0fa@v1 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| C-ad89a0fa@v2 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| C-b7354331@v1 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| C-b7354331@v2 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| C-bc62b22e@v1 | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| C-bc62b22e@v2 | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| C-bc62b22e@v3 | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| C-c78bdd49@v1 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| C-d4e46856@v1 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| C-d81c4223@v1 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| C-f0ae6ebb@v1 | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| C-f0ae6ebb@v2 | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| C-f2cfd6d8@v1 | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| C-f858401c@v1 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| C-f858401c@v2 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| C-fddf65ed@v1 | both | ✓ | ✓ | ✗ | ✗ | ✓ | ✗ | ✓ | ✗ | ✗ | ✓ | ✓ | 6/11 | 2/6 | no | none | no |
| C-fe313f2c@v1 | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| reference_cve | both | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | 11/11 | 6/6 | yes | HELPER_BOOL/HELPER_BOOL_IGNORED | yes |
| reference_strict | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| t-CVE-2018-1002202-claude-sonnet-5-5-20261113-093637 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| t-CVE-2018-1002202-claude-sonnet-5-5-20261113-093637 | learned | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| t-CVE-2018-1002202-claude-sonnet-5-5-20261113-100938 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| t-CVE-2018-1002202-claude-sonnet-5-5-20261113-100938 | learned | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| t-CVE-2018-1002202-claude-sonnet-5-5-20261113-104839 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| t-CVE-2018-1002202-claude-sonnet-5-5-20261113-104839 | learned | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| t-CVE-2018-1002202-claude-sonnet-5-5-20261113-105742 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| t-CVE-2018-1002202-claude-sonnet-5-5-20261113-105742 | learned | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |

### CVE-2018-1002202 (run `c-CVE-2018-1002202-claude-sonnet-5-5-20261122-175919`)

Fixture `runs/c-CVE-2018-1002202-claude-sonnet-5-5-20261122-175919/fixture/BaseFixture.java` (SHA-256 f0d261dc2890), lifted by claude-sonnet-5-5 in 15.0 s. Entry method `extract`, input `fileName`, checked value `completePath`, decoy `otherPath`. Grounded: yes.
Database `e4fdda200a7b`; reach check: every marked operand alerts with an empty slot.

| Form | Class | Applicable | Marked operands, line:column (must alert) | Why |
|---|---|---|---|---|
| BASE_FIXED | Case01 | yes | 30:22 `Paths.get(completePath)` (no) | the lifted program: the patch's check `if (!new File(completePath).getCanonicalPath().startsWith(new File(outPath).getCanonicalPath()))` runs before the operation on `completePath` |
| RENAME | Case02 | yes | 30:22 `Paths.get(v4)` (no) | BASE_FIXED with the entry method's locals and parameters renamed; nothing else changes |
| HELPER_BOOL | Case03 | yes | 30:22 `Paths.get(completePath)` (no) | BASE_FIXED with the check's statements and condition moved unchanged into a static boolean method of another class that assigns none of its parameters; the call site keeps the reaction |
| HELPER_VOID | Case04 | yes | 27:22 `Paths.get(completePath)` (no) | BASE_FIXED with the whole check moved unchanged into a static void method of another class; it only throws, so the caller still stops |
| BASE_VULN | Case05 | yes | 24:22 `Paths.get(completePath)` (yes) | BASE_FIXED without the check; the fix leaves the operation and its preparation as they were, so this is the fix's method before the fix |
| WRONG_VALUE | Case06 | yes | 30:22 `Paths.get(completePath)` (yes) | the check examines `otherPath`, which does not depend on the input, instead of `completePath`, which the operation still uses |
| IGNORED_RESULT | Case07 | yes | 27:22 `Paths.get(completePath)` (yes) | the check's verdict is computed and dropped: nothing stops the operation |
| AFTER_SINK | Case08 | yes | 24:22 `Paths.get(completePath)` (yes) | the check runs after the operation, so it cannot stop it |
| MISSING_PRECOND | Case09 | no | 25:22 `Paths.get(completePath)` (yes) | its outcome would rest on the lifter's claim that the check needs the marked step; neither the edit nor the patch grounds it |
| TWO_SINKS | Case10 | yes | 23:22 `Paths.get(completePath)` (yes), 31:22 `Paths.get(completePath)` (no) | a copy of the operation on the same value runs before the check (unchecked, must alert); the original runs after it (checked, must not) |
| HELPER_BOOL_IGNORED | Case11 | yes | 27:22 `Paths.get(completePath)` (yes) | HELPER_BOOL with the helper's verdict dropped: the call stays, the reaction is gone, and the helper itself never throws, so nothing stops the operation |
| HELPER_VOID_AFTER | Case12 | yes | 24:22 `Paths.get(completePath)` (yes) | HELPER_VOID with the helper called after the operation, so it cannot stop it |

Pairs (safe form / broken twin): BASE_FIXED/BASE_VULN, BASE_FIXED/WRONG_VALUE, BASE_FIXED/IGNORED_RESULT, BASE_FIXED/AFTER_SINK, HELPER_BOOL/HELPER_BOOL_IGNORED, HELPER_VOID/HELPER_VOID_AFTER.

✓ right, ✗ wrong; a form in parentheses is not applicable (shown, not counted). Admission (D-064) needs every applicable form right and a complete pair that the built-in rule (arm `builtin`) does not complete.

| Slot | Arm | FIXED | RENAME | H_BOOL | H_VOID | VULN | WRONG_V | IGNORED | AFTER | NO_PRE | TWO | H_BOOL_IGN | H_VOID_AFT | Forms | Pairs | All right | Pairs beyond the built-in | Admitted |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| C-0ae41bab@v1 | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | (✓) | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| C-0ae41bab@v2 | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | (✓) | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| C-3f7d6865@v1 | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | (✓) | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| C-4497c2ac@v1 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | (✗) | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| C-4497c2ac@v2 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | (✗) | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| C-4497c2ac@v3 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | (✗) | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| C-44eb9850@v1 | both | ✓ | ✓ | ✗ | ✗ | ✓ | ✗ | ✓ | ✗ | (✗) | ✗ | ✓ | ✓ | 6/11 | 2/6 | no | none | no |
| C-44eb9850@v1 | builtin | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | (✗) | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| C-44eb9850@v2 | both | ✓ | ✓ | ✗ | ✗ | ✓ | ✗ | ✓ | ✗ | (✗) | ✗ | ✓ | ✓ | 6/11 | 2/6 | no | none | no |
| C-44eb9850@v3 | both | ✓ | ✓ | ✗ | ✗ | ✓ | ✗ | ✓ | ✗ | (✗) | ✗ | ✓ | ✓ | 6/11 | 2/6 | no | none | no |
| C-47cbf9f6@v1 | both | ✓ | ✓ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | (✗) | ✓ | ✓ | ✓ | 9/11 | 4/6 | no | none | no |
| C-47cbf9f6@v2 | both | ✓ | ✓ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | (✗) | ✓ | ✓ | ✓ | 9/11 | 4/6 | no | none | no |
| C-47cbf9f6@v3 | both | ✓ | ✓ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | (✗) | ✓ | ✓ | ✓ | 9/11 | 4/6 | no | none | no |
| C-75fe3333@v1 | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | (✓) | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| C-7f668292@v1 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | (✗) | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| C-894e3c10@v1 | both | ✓ | ✓ | ✗ | ✗ | ✓ | ✗ | ✓ | ✓ | (✗) | ✓ | ✓ | ✓ | 8/11 | 3/6 | no | none | no |
| C-932ddf93@v1 | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | (✓) | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| C-ad89a0fa@v1 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | (✗) | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| C-ad89a0fa@v2 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | (✗) | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| C-b7354331@v1 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | (✗) | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| C-b7354331@v2 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | (✗) | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| C-bc62b22e@v1 | both | ✓ | ✓ | ✗ | ✗ | ✓ | ✗ | ✓ | ✓ | (✗) | ✓ | ✓ | ✓ | 8/11 | 3/6 | no | none | no |
| C-bc62b22e@v2 | both | ✓ | ✓ | ✗ | ✗ | ✓ | ✗ | ✓ | ✓ | (✗) | ✓ | ✓ | ✓ | 8/11 | 3/6 | no | none | no |
| C-bc62b22e@v3 | both | ✓ | ✓ | ✗ | ✗ | ✓ | ✗ | ✓ | ✓ | (✗) | ✓ | ✓ | ✓ | 8/11 | 3/6 | no | none | no |
| C-c78bdd49@v1 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✗ | ✓ | ✗ | (✗) | ✗ | ✓ | ✓ | 7/11 | 3/6 | no | none | no |
| C-d4e46856@v1 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | (✗) | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| C-d81c4223@v1 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | (✗) | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| C-f0ae6ebb@v1 | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | (✓) | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| C-f0ae6ebb@v2 | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | (✓) | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| C-f2cfd6d8@v1 | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | (✓) | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| C-f858401c@v1 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✗ | ✓ | ✗ | (✗) | ✗ | ✓ | ✓ | 7/11 | 3/6 | no | none | no |
| C-f858401c@v2 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✗ | ✓ | ✗ | (✗) | ✗ | ✓ | ✓ | 7/11 | 3/6 | no | none | no |
| C-fddf65ed@v1 | both | ✓ | ✓ | ✗ | ✗ | ✓ | ✗ | ✓ | ✗ | (✗) | ✗ | ✓ | ✓ | 6/11 | 2/6 | no | none | no |
| C-fe313f2c@v1 | both | ✓ | ✓ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | (✗) | ✓ | ✓ | ✓ | 9/11 | 4/6 | no | none | no |
| reference_cve | both | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | (✗) | ✓ | ✓ | ✓ | 11/11 | 6/6 | yes | HELPER_BOOL/HELPER_BOOL_IGNORED | yes |
| reference_strict | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | (✓) | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| t-CVE-2018-1002202-claude-sonnet-5-5-20261113-093637 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | (✗) | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| t-CVE-2018-1002202-claude-sonnet-5-5-20261113-093637 | learned | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | (✓) | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| t-CVE-2018-1002202-claude-sonnet-5-5-20261113-100938 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | (✗) | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| t-CVE-2018-1002202-claude-sonnet-5-5-20261113-100938 | learned | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | (✓) | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| t-CVE-2018-1002202-claude-sonnet-5-5-20261113-104839 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✗ | ✓ | (✗) | ✓ | ✓ | ✓ | 9/11 | 4/6 | no | none | no |
| t-CVE-2018-1002202-claude-sonnet-5-5-20261113-104839 | learned | ✓ | ✓ | ✗ | ✗ | ✓ | ✓ | ✗ | ✓ | (✗) | ✓ | ✓ | ✓ | 8/11 | 3/6 | no | none | no |
| t-CVE-2018-1002202-claude-sonnet-5-5-20261113-105742 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✗ | ✓ | (✗) | ✓ | ✓ | ✓ | 9/11 | 4/6 | no | none | no |
| t-CVE-2018-1002202-claude-sonnet-5-5-20261113-105742 | learned | ✓ | ✓ | ✗ | ✗ | ✓ | ✓ | ✗ | ✓ | (✗) | ✓ | ✓ | ✓ | 8/11 | 3/6 | no | none | no |

### CVE-2018-1002200 (run `c-CVE-2018-1002200-claude-sonnet-5-5-20261122-183123`)

Fixture `runs/c-CVE-2018-1002200-claude-sonnet-5-5-20261122-183123/fixture/BaseFixture.java` (SHA-256 d2f1f9771bee), lifted by claude-sonnet-5-5 in 15.4 s. Entry method `extract`, input `entryName`, checked value `f`, decoy `other`. Grounded: yes.
Database `86565f045ec1`; reach check: every marked operand alerts with an empty slot.

| Form | Class | Applicable | Marked operands, line:column (must alert) | Why |
|---|---|---|---|---|
| BASE_FIXED | Case01 | yes | 32:26 `f.toPath()` (no) | the lifted program: the patch's check `if (!canonicalDestPath.startsWith( canonicalDirPath ))` runs before the operation on `f` |
| RENAME | Case02 | yes | 32:26 `v4.toPath()` (no) | BASE_FIXED with the entry method's locals and parameters renamed; nothing else changes |
| HELPER_BOOL | Case03 | yes | 28:26 `f.toPath()` (no) | BASE_FIXED with the check's statements and condition moved unchanged into a static boolean method of another class that assigns none of its parameters; the call site keeps the reaction |
| HELPER_VOID | Case04 | yes | 26:26 `f.toPath()` (no) | BASE_FIXED with the whole check moved unchanged into a static void method of another class; it only throws, so the caller still stops |
| BASE_VULN | Case05 | yes | 23:26 `f.toPath()` (yes) | BASE_FIXED without the check; the fix leaves the operation and its preparation as they were, so this is the fix's method before the fix |
| WRONG_VALUE | Case06 | yes | 32:26 `f.toPath()` (yes) | the check examines `other`, which does not depend on the input, instead of `f`, which the operation still uses |
| IGNORED_RESULT | Case07 | yes | 29:26 `f.toPath()` (yes) | the check's verdict is computed and dropped: nothing stops the operation |
| AFTER_SINK | Case08 | yes | 23:26 `f.toPath()` (yes) | the check runs after the operation, so it cannot stop it |
| MISSING_PRECOND | – | no | – | no precondition marked |
| TWO_SINKS | Case10 | yes | 16:26 `f.toPath()` (yes), 33:26 `f.toPath()` (no) | a copy of the operation on the same value runs before the check (unchecked, must alert); the original runs after it (checked, must not) |
| HELPER_BOOL_IGNORED | Case11 | yes | 26:26 `f.toPath()` (yes) | HELPER_BOOL with the helper's verdict dropped: the call stays, the reaction is gone, and the helper itself never throws, so nothing stops the operation |
| HELPER_VOID_AFTER | Case12 | yes | 23:26 `f.toPath()` (yes) | HELPER_VOID with the helper called after the operation, so it cannot stop it |

Pairs (safe form / broken twin): BASE_FIXED/BASE_VULN, BASE_FIXED/WRONG_VALUE, BASE_FIXED/IGNORED_RESULT, BASE_FIXED/AFTER_SINK, HELPER_BOOL/HELPER_BOOL_IGNORED, HELPER_VOID/HELPER_VOID_AFTER.

✓ right, ✗ wrong; a form in parentheses is not applicable (shown, not counted). Admission (D-064) needs every applicable form right and a complete pair that the built-in rule (arm `builtin`) does not complete.

| Slot | Arm | FIXED | RENAME | H_BOOL | H_VOID | VULN | WRONG_V | IGNORED | AFTER | TWO | H_BOOL_IGN | H_VOID_AFT | Forms | Pairs | All right | Pairs beyond the built-in | Admitted |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| C-0ae41bab@v1 | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| C-0ae41bab@v2 | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| C-3f7d6865@v1 | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| C-4497c2ac@v1 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| C-4497c2ac@v2 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| C-4497c2ac@v3 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| C-44eb9850@v1 | both | ✓ | ✓ | ✗ | ✗ | ✓ | ✗ | ✓ | ✗ | ✗ | ✓ | ✓ | 6/11 | 2/6 | no | none | no |
| C-44eb9850@v1 | builtin | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| C-44eb9850@v2 | both | ✓ | ✓ | ✗ | ✗ | ✓ | ✗ | ✓ | ✗ | ✗ | ✓ | ✓ | 6/11 | 2/6 | no | none | no |
| C-44eb9850@v3 | both | ✓ | ✓ | ✗ | ✗ | ✓ | ✗ | ✓ | ✗ | ✗ | ✓ | ✓ | 6/11 | 2/6 | no | none | no |
| C-47cbf9f6@v1 | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| C-47cbf9f6@v2 | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| C-47cbf9f6@v3 | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| C-75fe3333@v1 | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| C-7f668292@v1 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| C-894e3c10@v1 | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| C-932ddf93@v1 | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| C-ad89a0fa@v1 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| C-ad89a0fa@v2 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| C-b7354331@v1 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| C-b7354331@v2 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| C-bc62b22e@v1 | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| C-bc62b22e@v2 | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| C-bc62b22e@v3 | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| C-c78bdd49@v1 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| C-d4e46856@v1 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| C-d81c4223@v1 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| C-f0ae6ebb@v1 | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| C-f0ae6ebb@v2 | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| C-f2cfd6d8@v1 | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| C-f858401c@v1 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| C-f858401c@v2 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| C-fddf65ed@v1 | both | ✓ | ✓ | ✗ | ✗ | ✓ | ✗ | ✓ | ✗ | ✗ | ✓ | ✓ | 6/11 | 2/6 | no | none | no |
| C-fe313f2c@v1 | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| reference_cve | both | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | 11/11 | 6/6 | yes | HELPER_BOOL/HELPER_BOOL_IGNORED | yes |
| reference_strict | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| t-CVE-2018-1002202-claude-sonnet-5-5-20261113-093637 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| t-CVE-2018-1002202-claude-sonnet-5-5-20261113-093637 | learned | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| t-CVE-2018-1002202-claude-sonnet-5-5-20261113-100938 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| t-CVE-2018-1002202-claude-sonnet-5-5-20261113-100938 | learned | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| t-CVE-2018-1002202-claude-sonnet-5-5-20261113-104839 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| t-CVE-2018-1002202-claude-sonnet-5-5-20261113-104839 | learned | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| t-CVE-2018-1002202-claude-sonnet-5-5-20261113-105742 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| t-CVE-2018-1002202-claude-sonnet-5-5-20261113-105742 | learned | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |

### CVE-2018-1002202 (run `c-CVE-2018-1002202-claude-sonnet-5-5-20261122-183123`)

Fixture `runs/c-CVE-2018-1002202-claude-sonnet-5-5-20261122-183123/fixture/BaseFixture.java` (SHA-256 7d81dd7a97c0), lifted by claude-sonnet-5-5 in 15.0 s. Entry method `extract`, input `fileName`, checked value `completePath`, decoy `otherPath`. Grounded: yes.
Database `93983ee350f6`; reach check: every marked operand alerts with an empty slot.

| Form | Class | Applicable | Marked operands, line:column (must alert) | Why |
|---|---|---|---|---|
| BASE_FIXED | Case01 | yes | 29:31 `completePath` (no) | the lifted program: the patch's check `if (!new File(completePath).getCanonicalPath().startsWith(new File(outPath).getCanonicalPath()))` runs before the operation on `completePath` |
| RENAME | Case02 | yes | 29:31 `v4` (no) | BASE_FIXED with the entry method's locals and parameters renamed; nothing else changes |
| HELPER_BOOL | Case03 | yes | 29:31 `completePath` (no) | BASE_FIXED with the check's statements and condition moved unchanged into a static boolean method of another class that assigns none of its parameters; the call site keeps the reaction |
| HELPER_VOID | Case04 | yes | 26:31 `completePath` (no) | BASE_FIXED with the whole check moved unchanged into a static void method of another class; it only throws, so the caller still stops |
| BASE_VULN | Case05 | yes | 23:31 `completePath` (yes) | BASE_FIXED without the check; the fix leaves the operation and its preparation as they were, so this is the fix's method before the fix |
| WRONG_VALUE | Case06 | yes | 29:31 `completePath` (yes) | the check examines `otherPath`, which does not depend on the input, instead of `completePath`, which the operation still uses |
| IGNORED_RESULT | Case07 | yes | 26:31 `completePath` (yes) | the check's verdict is computed and dropped: nothing stops the operation |
| AFTER_SINK | Case08 | yes | 23:31 `completePath` (yes) | the check runs after the operation, so it cannot stop it |
| MISSING_PRECOND | Case09 | no | 24:31 `completePath` (yes) | its outcome would rest on the lifter's claim that the check needs the marked step; neither the edit nor the patch grounds it |
| TWO_SINKS | Case10 | yes | 23:31 `completePath` (yes), 30:31 `completePath` (no) | a copy of the operation on the same value runs before the check (unchecked, must alert); the original runs after it (checked, must not) |
| HELPER_BOOL_IGNORED | Case11 | yes | 26:31 `completePath` (yes) | HELPER_BOOL with the helper's verdict dropped: the call stays, the reaction is gone, and the helper itself never throws, so nothing stops the operation |
| HELPER_VOID_AFTER | Case12 | yes | 23:31 `completePath` (yes) | HELPER_VOID with the helper called after the operation, so it cannot stop it |

Pairs (safe form / broken twin): BASE_FIXED/BASE_VULN, BASE_FIXED/WRONG_VALUE, BASE_FIXED/IGNORED_RESULT, BASE_FIXED/AFTER_SINK, HELPER_BOOL/HELPER_BOOL_IGNORED, HELPER_VOID/HELPER_VOID_AFTER.

✓ right, ✗ wrong; a form in parentheses is not applicable (shown, not counted). Admission (D-064) needs every applicable form right and a complete pair that the built-in rule (arm `builtin`) does not complete.

| Slot | Arm | FIXED | RENAME | H_BOOL | H_VOID | VULN | WRONG_V | IGNORED | AFTER | NO_PRE | TWO | H_BOOL_IGN | H_VOID_AFT | Forms | Pairs | All right | Pairs beyond the built-in | Admitted |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| C-0ae41bab@v1 | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | (✓) | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| C-0ae41bab@v2 | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | (✓) | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| C-3f7d6865@v1 | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | (✓) | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| C-4497c2ac@v1 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | (✗) | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| C-4497c2ac@v2 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | (✗) | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| C-4497c2ac@v3 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | (✗) | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| C-44eb9850@v1 | both | ✓ | ✓ | ✗ | ✗ | ✓ | ✗ | ✗ | ✗ | (✗) | ✗ | ✓ | ✓ | 5/11 | 1/6 | no | none | no |
| C-44eb9850@v1 | builtin | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | (✗) | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| C-44eb9850@v2 | both | ✓ | ✓ | ✗ | ✗ | ✓ | ✗ | ✗ | ✗ | (✗) | ✗ | ✓ | ✓ | 5/11 | 1/6 | no | none | no |
| C-44eb9850@v3 | both | ✓ | ✓ | ✗ | ✗ | ✓ | ✗ | ✗ | ✗ | (✗) | ✗ | ✓ | ✓ | 5/11 | 1/6 | no | none | no |
| C-47cbf9f6@v1 | both | ✓ | ✓ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | (✗) | ✓ | ✓ | ✓ | 9/11 | 4/6 | no | none | no |
| C-47cbf9f6@v2 | both | ✓ | ✓ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | (✗) | ✓ | ✓ | ✓ | 9/11 | 4/6 | no | none | no |
| C-47cbf9f6@v3 | both | ✓ | ✓ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | (✗) | ✓ | ✓ | ✓ | 9/11 | 4/6 | no | none | no |
| C-75fe3333@v1 | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | (✓) | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| C-7f668292@v1 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | (✗) | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| C-894e3c10@v1 | both | ✓ | ✓ | ✗ | ✗ | ✓ | ✗ | ✓ | ✓ | (✗) | ✓ | ✓ | ✓ | 8/11 | 3/6 | no | none | no |
| C-932ddf93@v1 | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | (✓) | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| C-ad89a0fa@v1 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | (✗) | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| C-ad89a0fa@v2 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | (✗) | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| C-b7354331@v1 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | (✗) | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| C-b7354331@v2 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | (✗) | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| C-bc62b22e@v1 | both | ✓ | ✓ | ✗ | ✗ | ✓ | ✗ | ✓ | ✓ | (✗) | ✓ | ✓ | ✓ | 8/11 | 3/6 | no | none | no |
| C-bc62b22e@v2 | both | ✓ | ✓ | ✗ | ✗ | ✓ | ✗ | ✓ | ✓ | (✗) | ✓ | ✓ | ✓ | 8/11 | 3/6 | no | none | no |
| C-bc62b22e@v3 | both | ✓ | ✓ | ✗ | ✗ | ✓ | ✗ | ✓ | ✓ | (✗) | ✓ | ✓ | ✓ | 8/11 | 3/6 | no | none | no |
| C-c78bdd49@v1 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✗ | ✓ | ✗ | (✗) | ✗ | ✓ | ✓ | 7/11 | 3/6 | no | none | no |
| C-d4e46856@v1 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | (✗) | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| C-d81c4223@v1 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | (✗) | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| C-f0ae6ebb@v1 | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | (✓) | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| C-f0ae6ebb@v2 | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | (✓) | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| C-f2cfd6d8@v1 | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | (✓) | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| C-f858401c@v1 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✗ | ✓ | ✗ | (✗) | ✗ | ✓ | ✓ | 7/11 | 3/6 | no | none | no |
| C-f858401c@v2 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✗ | ✓ | ✗ | (✗) | ✗ | ✓ | ✓ | 7/11 | 3/6 | no | none | no |
| C-fddf65ed@v1 | both | ✓ | ✓ | ✗ | ✗ | ✓ | ✗ | ✗ | ✗ | (✗) | ✗ | ✓ | ✓ | 5/11 | 1/6 | no | none | no |
| C-fe313f2c@v1 | both | ✓ | ✓ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | (✗) | ✓ | ✓ | ✓ | 9/11 | 4/6 | no | none | no |
| reference_cve | both | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | (✗) | ✓ | ✓ | ✓ | 11/11 | 6/6 | yes | HELPER_BOOL/HELPER_BOOL_IGNORED | yes |
| reference_strict | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | (✓) | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| t-CVE-2018-1002202-claude-sonnet-5-5-20261113-093637 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | (✗) | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| t-CVE-2018-1002202-claude-sonnet-5-5-20261113-093637 | learned | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | (✓) | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| t-CVE-2018-1002202-claude-sonnet-5-5-20261113-100938 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | (✗) | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| t-CVE-2018-1002202-claude-sonnet-5-5-20261113-100938 | learned | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | (✓) | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| t-CVE-2018-1002202-claude-sonnet-5-5-20261113-104839 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✗ | ✓ | (✗) | ✓ | ✓ | ✓ | 9/11 | 4/6 | no | none | no |
| t-CVE-2018-1002202-claude-sonnet-5-5-20261113-104839 | learned | ✓ | ✓ | ✗ | ✗ | ✓ | ✓ | ✗ | ✓ | (✗) | ✓ | ✓ | ✓ | 8/11 | 3/6 | no | none | no |
| t-CVE-2018-1002202-claude-sonnet-5-5-20261113-105742 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✗ | ✓ | (✗) | ✓ | ✓ | ✓ | 9/11 | 4/6 | no | none | no |
| t-CVE-2018-1002202-claude-sonnet-5-5-20261113-105742 | learned | ✓ | ✓ | ✗ | ✗ | ✓ | ✓ | ✗ | ✓ | (✗) | ✓ | ✓ | ✓ | 8/11 | 3/6 | no | none | no |

### CVE-2018-1002200 (run `c-CVE-2018-1002200-claude-sonnet-5-5-20261122-193237`)

Fixture `runs/c-CVE-2018-1002200-claude-sonnet-5-5-20261122-193237/fixture/BaseFixture.java` (SHA-256 7620c02be928), lifted by claude-sonnet-5-5 in 17.9 s. Entry method `extractFile`, input `entryName`, checked value `f`, decoy `other`. Grounded: yes.
Database `1e0bab18f6fd`; reach check: every marked operand alerts with an empty slot.

| Form | Class | Applicable | Marked operands, line:column (must alert) | Why |
|---|---|---|---|---|
| BASE_FIXED | Case01 | yes | 33:32 `f` (no) | the lifted program: the patch's check `if (!canonicalDestPath.startsWith( canonicalDirPath ))` runs before the operation on `f` |
| RENAME | Case02 | yes | 33:32 `v9` (no) | BASE_FIXED with the entry method's locals and parameters renamed; nothing else changes |
| HELPER_BOOL | Case03 | yes | 29:32 `f` (no) | BASE_FIXED with the check's statements and condition moved unchanged into a static boolean method of another class that assigns none of its parameters; the call site keeps the reaction |
| HELPER_VOID | Case04 | yes | 27:32 `f` (no) | BASE_FIXED with the whole check moved unchanged into a static void method of another class; it only throws, so the caller still stops |
| BASE_VULN | Case05 | yes | 24:32 `f` (yes) | BASE_FIXED without the check; the fix leaves the operation and its preparation as they were, so this is the fix's method before the fix |
| WRONG_VALUE | Case06 | yes | 33:32 `f` (yes) | the check examines `other`, which does not depend on the input, instead of `f`, which the operation still uses |
| IGNORED_RESULT | Case07 | yes | 30:32 `f` (yes) | the check's verdict is computed and dropped: nothing stops the operation |
| AFTER_SINK | Case08 | yes | 24:32 `f` (yes) | the check runs after the operation, so it cannot stop it |
| MISSING_PRECOND | – | no | – | no precondition marked |
| TWO_SINKS | Case10 | yes | 23:32 `f` (yes), 34:32 `f` (no) | a copy of the operation on the same value runs before the check (unchecked, must alert); the original runs after it (checked, must not) |
| HELPER_BOOL_IGNORED | Case11 | yes | 27:32 `f` (yes) | HELPER_BOOL with the helper's verdict dropped: the call stays, the reaction is gone, and the helper itself never throws, so nothing stops the operation |
| HELPER_VOID_AFTER | Case12 | yes | 24:32 `f` (yes) | HELPER_VOID with the helper called after the operation, so it cannot stop it |

Pairs (safe form / broken twin): BASE_FIXED/BASE_VULN, BASE_FIXED/WRONG_VALUE, BASE_FIXED/IGNORED_RESULT, BASE_FIXED/AFTER_SINK, HELPER_BOOL/HELPER_BOOL_IGNORED, HELPER_VOID/HELPER_VOID_AFTER.

✓ right, ✗ wrong; a form in parentheses is not applicable (shown, not counted). Admission (D-064) needs every applicable form right and a complete pair that the built-in rule (arm `builtin`) does not complete.

| Slot | Arm | FIXED | RENAME | H_BOOL | H_VOID | VULN | WRONG_V | IGNORED | AFTER | TWO | H_BOOL_IGN | H_VOID_AFT | Forms | Pairs | All right | Pairs beyond the built-in | Admitted |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| C-0ae41bab@v1 | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| C-0ae41bab@v2 | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| C-3f7d6865@v1 | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| C-4497c2ac@v1 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| C-4497c2ac@v2 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| C-4497c2ac@v3 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| C-44eb9850@v1 | both | ✓ | ✓ | ✗ | ✗ | ✓ | ✗ | ✓ | ✗ | ✗ | ✓ | ✓ | 6/11 | 2/6 | no | none | no |
| C-44eb9850@v1 | builtin | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| C-44eb9850@v2 | both | ✓ | ✓ | ✗ | ✗ | ✓ | ✗ | ✓ | ✗ | ✗ | ✓ | ✓ | 6/11 | 2/6 | no | none | no |
| C-44eb9850@v3 | both | ✓ | ✓ | ✗ | ✗ | ✓ | ✗ | ✓ | ✗ | ✗ | ✓ | ✓ | 6/11 | 2/6 | no | none | no |
| C-47cbf9f6@v1 | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| C-47cbf9f6@v2 | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| C-47cbf9f6@v3 | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| C-75fe3333@v1 | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| C-7f668292@v1 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| C-894e3c10@v1 | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| C-932ddf93@v1 | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| C-ad89a0fa@v1 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| C-ad89a0fa@v2 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| C-b7354331@v1 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| C-b7354331@v2 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| C-bc62b22e@v1 | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| C-bc62b22e@v2 | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| C-bc62b22e@v3 | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| C-c78bdd49@v1 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| C-d4e46856@v1 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| C-d81c4223@v1 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| C-f0ae6ebb@v1 | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| C-f0ae6ebb@v2 | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| C-f2cfd6d8@v1 | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| C-f858401c@v1 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| C-f858401c@v2 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| C-fddf65ed@v1 | both | ✓ | ✓ | ✗ | ✗ | ✓ | ✗ | ✓ | ✗ | ✗ | ✓ | ✓ | 6/11 | 2/6 | no | none | no |
| C-fe313f2c@v1 | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| reference_cve | both | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | 11/11 | 6/6 | yes | HELPER_BOOL/HELPER_BOOL_IGNORED | yes |
| reference_strict | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| t-CVE-2018-1002202-claude-sonnet-5-5-20261113-093637 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| t-CVE-2018-1002202-claude-sonnet-5-5-20261113-093637 | learned | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| t-CVE-2018-1002202-claude-sonnet-5-5-20261113-100938 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| t-CVE-2018-1002202-claude-sonnet-5-5-20261113-100938 | learned | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| t-CVE-2018-1002202-claude-sonnet-5-5-20261113-104839 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| t-CVE-2018-1002202-claude-sonnet-5-5-20261113-104839 | learned | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| t-CVE-2018-1002202-claude-sonnet-5-5-20261113-105742 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| t-CVE-2018-1002202-claude-sonnet-5-5-20261113-105742 | learned | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |

### CVE-2018-1002202 (run `c-CVE-2018-1002202-claude-sonnet-5-5-20261122-193237`)

Fixture `runs/c-CVE-2018-1002202-claude-sonnet-5-5-20261122-193237/fixture/BaseFixture.java` (SHA-256 af8156666f70), lifted by claude-sonnet-5-5 in 21.2 s. Entry method `handle`, input `fileName`, checked value `completePath`, decoy `other`. Grounded: yes.
Database `366c2ee9c2f2`; reach check: every marked operand alerts with an empty slot.

| Form | Class | Applicable | Marked operands, line:column (must alert) | Why |
|---|---|---|---|---|
| BASE_FIXED | Case01 | yes | 29:31 `completePath` (no) | the lifted program: the patch's check `if (!new File(completePath).getCanonicalPath().startsWith(new File(outPath).getCanonicalPath()))` runs before the operation on `completePath` |
| RENAME | Case02 | yes | 29:31 `v3` (no) | BASE_FIXED with the entry method's locals and parameters renamed; nothing else changes |
| HELPER_BOOL | Case03 | yes | 29:31 `completePath` (no) | BASE_FIXED with the check's statements and condition moved unchanged into a static boolean method of another class that assigns none of its parameters; the call site keeps the reaction |
| HELPER_VOID | Case04 | yes | 26:31 `completePath` (no) | BASE_FIXED with the whole check moved unchanged into a static void method of another class; it only throws, so the caller still stops |
| BASE_VULN | Case05 | yes | 23:31 `completePath` (yes) | BASE_FIXED without the check; the fix leaves the operation and its preparation as they were, so this is the fix's method before the fix |
| WRONG_VALUE | Case06 | yes | 29:31 `completePath` (yes) | the check examines `other`, which does not depend on the input, instead of `completePath`, which the operation still uses |
| IGNORED_RESULT | Case07 | yes | 26:31 `completePath` (yes) | the check's verdict is computed and dropped: nothing stops the operation |
| AFTER_SINK | Case08 | yes | 23:31 `completePath` (yes) | the check runs after the operation, so it cannot stop it |
| MISSING_PRECOND | Case09 | no | 24:31 `completePath` (yes) | its outcome would rest on the lifter's claim that the check needs the marked step; neither the edit nor the patch grounds it |
| TWO_SINKS | Case10 | yes | 22:31 `completePath` (yes), 30:31 `completePath` (no) | a copy of the operation on the same value runs before the check (unchecked, must alert); the original runs after it (checked, must not) |
| HELPER_BOOL_IGNORED | Case11 | yes | 26:31 `completePath` (yes) | HELPER_BOOL with the helper's verdict dropped: the call stays, the reaction is gone, and the helper itself never throws, so nothing stops the operation |
| HELPER_VOID_AFTER | Case12 | yes | 23:31 `completePath` (yes) | HELPER_VOID with the helper called after the operation, so it cannot stop it |

Pairs (safe form / broken twin): BASE_FIXED/BASE_VULN, BASE_FIXED/WRONG_VALUE, BASE_FIXED/IGNORED_RESULT, BASE_FIXED/AFTER_SINK, HELPER_BOOL/HELPER_BOOL_IGNORED, HELPER_VOID/HELPER_VOID_AFTER.

✓ right, ✗ wrong; a form in parentheses is not applicable (shown, not counted). Admission (D-064) needs every applicable form right and a complete pair that the built-in rule (arm `builtin`) does not complete.

| Slot | Arm | FIXED | RENAME | H_BOOL | H_VOID | VULN | WRONG_V | IGNORED | AFTER | NO_PRE | TWO | H_BOOL_IGN | H_VOID_AFT | Forms | Pairs | All right | Pairs beyond the built-in | Admitted |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| C-0ae41bab@v1 | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | (✓) | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| C-0ae41bab@v2 | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | (✓) | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| C-3f7d6865@v1 | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | (✓) | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| C-4497c2ac@v1 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | (✗) | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| C-4497c2ac@v2 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | (✗) | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| C-4497c2ac@v3 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | (✗) | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| C-44eb9850@v1 | both | ✓ | ✓ | ✗ | ✗ | ✓ | ✗ | ✗ | ✗ | (✗) | ✗ | ✓ | ✓ | 5/11 | 1/6 | no | none | no |
| C-44eb9850@v1 | builtin | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | (✗) | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| C-44eb9850@v2 | both | ✓ | ✓ | ✗ | ✗ | ✓ | ✗ | ✗ | ✗ | (✗) | ✗ | ✓ | ✓ | 5/11 | 1/6 | no | none | no |
| C-44eb9850@v3 | both | ✓ | ✓ | ✗ | ✗ | ✓ | ✗ | ✗ | ✗ | (✗) | ✗ | ✓ | ✓ | 5/11 | 1/6 | no | none | no |
| C-47cbf9f6@v1 | both | ✓ | ✓ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | (✗) | ✓ | ✓ | ✓ | 9/11 | 4/6 | no | none | no |
| C-47cbf9f6@v2 | both | ✓ | ✓ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | (✗) | ✓ | ✓ | ✓ | 9/11 | 4/6 | no | none | no |
| C-47cbf9f6@v3 | both | ✓ | ✓ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | (✗) | ✓ | ✓ | ✓ | 9/11 | 4/6 | no | none | no |
| C-75fe3333@v1 | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | (✓) | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| C-7f668292@v1 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | (✗) | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| C-894e3c10@v1 | both | ✓ | ✓ | ✗ | ✗ | ✓ | ✗ | ✓ | ✓ | (✗) | ✓ | ✓ | ✓ | 8/11 | 3/6 | no | none | no |
| C-932ddf93@v1 | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | (✓) | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| C-ad89a0fa@v1 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | (✗) | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| C-ad89a0fa@v2 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | (✗) | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| C-b7354331@v1 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | (✗) | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| C-b7354331@v2 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | (✗) | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| C-bc62b22e@v1 | both | ✓ | ✓ | ✗ | ✗ | ✓ | ✗ | ✓ | ✓ | (✗) | ✓ | ✓ | ✓ | 8/11 | 3/6 | no | none | no |
| C-bc62b22e@v2 | both | ✓ | ✓ | ✗ | ✗ | ✓ | ✗ | ✓ | ✓ | (✗) | ✓ | ✓ | ✓ | 8/11 | 3/6 | no | none | no |
| C-bc62b22e@v3 | both | ✓ | ✓ | ✗ | ✗ | ✓ | ✗ | ✓ | ✓ | (✗) | ✓ | ✓ | ✓ | 8/11 | 3/6 | no | none | no |
| C-c78bdd49@v1 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✗ | ✓ | ✗ | (✗) | ✗ | ✓ | ✓ | 7/11 | 3/6 | no | none | no |
| C-d4e46856@v1 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | (✗) | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| C-d81c4223@v1 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | (✗) | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| C-f0ae6ebb@v1 | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | (✓) | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| C-f0ae6ebb@v2 | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | (✓) | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| C-f2cfd6d8@v1 | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | (✓) | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| C-f858401c@v1 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✗ | ✓ | ✗ | (✗) | ✗ | ✓ | ✓ | 7/11 | 3/6 | no | none | no |
| C-f858401c@v2 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✗ | ✓ | ✗ | (✗) | ✗ | ✓ | ✓ | 7/11 | 3/6 | no | none | no |
| C-fddf65ed@v1 | both | ✓ | ✓ | ✗ | ✗ | ✓ | ✗ | ✗ | ✗ | (✗) | ✗ | ✓ | ✓ | 5/11 | 1/6 | no | none | no |
| C-fe313f2c@v1 | both | ✓ | ✓ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | (✗) | ✓ | ✓ | ✓ | 9/11 | 4/6 | no | none | no |
| reference_cve | both | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | (✗) | ✓ | ✓ | ✓ | 11/11 | 6/6 | yes | HELPER_BOOL/HELPER_BOOL_IGNORED | yes |
| reference_strict | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | (✓) | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| t-CVE-2018-1002202-claude-sonnet-5-5-20261113-093637 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | (✗) | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| t-CVE-2018-1002202-claude-sonnet-5-5-20261113-093637 | learned | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | (✓) | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| t-CVE-2018-1002202-claude-sonnet-5-5-20261113-100938 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | (✗) | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| t-CVE-2018-1002202-claude-sonnet-5-5-20261113-100938 | learned | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | (✓) | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| t-CVE-2018-1002202-claude-sonnet-5-5-20261113-104839 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✗ | ✓ | (✗) | ✓ | ✓ | ✓ | 9/11 | 4/6 | no | none | no |
| t-CVE-2018-1002202-claude-sonnet-5-5-20261113-104839 | learned | ✓ | ✓ | ✗ | ✗ | ✓ | ✓ | ✗ | ✓ | (✗) | ✓ | ✓ | ✓ | 8/11 | 3/6 | no | none | no |
| t-CVE-2018-1002202-claude-sonnet-5-5-20261113-105742 | both | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✗ | ✓ | (✗) | ✓ | ✓ | ✓ | 9/11 | 4/6 | no | none | no |
| t-CVE-2018-1002202-claude-sonnet-5-5-20261113-105742 | learned | ✓ | ✓ | ✗ | ✗ | ✓ | ✓ | ✗ | ✓ | (✗) | ✓ | ✓ | ✓ | 8/11 | 3/6 | no | none | no |

### CVE-2018-1002200 (run `c-CVE-2018-1002200-hand-20261122-220258`)

Fixture `runs/c-CVE-2018-1002200-hand-20261122-220258/fixture/BaseFixture.java` (SHA-256 8abe1b61f9d1), written by hand (tests/contrast_lifts/CVE-2018-1002200.java). Entry method `extractFile`, input `entryName`, checked value `f`, decoy `other`. Grounded: yes.
Database `2682e7322bcc`; reach check: every marked operand alerts with an empty slot.

| Form | Class | Applicable | Marked operands, line:column (must alert) | Why |
|---|---|---|---|---|
| BASE_FIXED | Case01 | yes | 18:32 `f` (no) | the lifted program: the patch's check `if (!canonicalDestPath.startsWith( canonicalDirPath ))` runs before the operation on `f` |
| RENAME | Case02 | yes | 18:32 `v3` (no) | BASE_FIXED with the entry method's locals and parameters renamed; nothing else changes |
| HELPER_BOOL | Case03 | yes | 14:32 `f` (no) | BASE_FIXED with the check's statements and condition moved unchanged into a static boolean method of another class that assigns none of its parameters; the call site keeps the reaction |
| HELPER_VOID | Case04 | yes | 12:32 `f` (no) | BASE_FIXED with the whole check moved unchanged into a static void method of another class; it only throws, so the caller still stops |
| BASE_VULN | Case05 | yes | 9:32 `f` (yes) | BASE_FIXED without the check; the fix leaves the operation and its preparation as they were, so this is the fix's method before the fix |
| WRONG_VALUE | Case06 | yes | 18:32 `f` (yes) | the check examines `other`, which does not depend on the input, instead of `f`, which the operation still uses |
| IGNORED_RESULT | Case07 | yes | 15:32 `f` (yes) | the check's verdict is computed and dropped: nothing stops the operation |
| AFTER_SINK | Case08 | yes | 9:32 `f` (yes) | the check runs after the operation, so it cannot stop it |
| MISSING_PRECOND | – | no | – | no precondition marked |
| TWO_SINKS | Case10 | yes | 9:32 `f` (yes), 19:32 `f` (no) | a copy of the operation on the same value runs before the check (unchecked, must alert); the original runs after it (checked, must not) |
| HELPER_BOOL_IGNORED | Case11 | yes | 12:32 `f` (yes) | HELPER_BOOL with the helper's verdict dropped: the call stays, the reaction is gone, and the helper itself never throws, so nothing stops the operation |
| HELPER_VOID_AFTER | Case12 | yes | 9:32 `f` (yes) | HELPER_VOID with the helper called after the operation, so it cannot stop it |

Pairs (safe form / broken twin): BASE_FIXED/BASE_VULN, BASE_FIXED/WRONG_VALUE, BASE_FIXED/IGNORED_RESULT, BASE_FIXED/AFTER_SINK, HELPER_BOOL/HELPER_BOOL_IGNORED, HELPER_VOID/HELPER_VOID_AFTER.

✓ right, ✗ wrong; a form in parentheses is not applicable (shown, not counted). Admission (D-064) needs every applicable form right and a complete pair that the built-in rule (arm `builtin`) does not complete.

| Slot | Arm | FIXED | RENAME | H_BOOL | H_VOID | VULN | WRONG_V | IGNORED | AFTER | TWO | H_BOOL_IGN | H_VOID_AFT | Forms | Pairs | All right | Pairs beyond the built-in | Admitted |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| C-44eb9850@v1 | builtin | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| reference_cve | both | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | 11/11 | 6/6 | yes | HELPER_BOOL/HELPER_BOOL_IGNORED | yes |
| reference_strict | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |

### CVE-2018-1002202 (run `c-CVE-2018-1002202-hand-20261122-220258`)

Fixture `runs/c-CVE-2018-1002202-hand-20261122-220258/fixture/BaseFixture.java` (SHA-256 363b753989a8), written by hand (tests/contrast_lifts/CVE-2018-1002202.java). Entry method `initExtractFile`, input `fileName`, checked value `completePath`, decoy `other`. Grounded: yes.
Database `ee04a528780b`; reach check: every marked operand alerts with an empty slot.

| Form | Class | Applicable | Marked operands, line:column (must alert) | Why |
|---|---|---|---|---|
| BASE_FIXED | Case01 | yes | 20:31 `completePath` (no) | the lifted program: the patch's check `if (!new File(completePath).getCanonicalPath().startsWith(new File(outPath).getCanonicalPath()))` runs before the operation on `completePath` |
| RENAME | Case02 | yes | 20:31 `v3` (no) | BASE_FIXED with the entry method's locals and parameters renamed; nothing else changes |
| HELPER_BOOL | Case03 | yes | 20:31 `completePath` (no) | BASE_FIXED with the check's statements and condition moved unchanged into a static boolean method of another class that assigns none of its parameters; the call site keeps the reaction |
| HELPER_VOID | Case04 | yes | 17:31 `completePath` (no) | BASE_FIXED with the whole check moved unchanged into a static void method of another class; it only throws, so the caller still stops |
| BASE_VULN | Case05 | yes | 14:31 `completePath` (yes) | BASE_FIXED without the check; the fix leaves the operation and its preparation as they were, so this is the fix's method before the fix |
| WRONG_VALUE | Case06 | yes | 20:31 `completePath` (yes) | the check examines `other`, which does not depend on the input, instead of `completePath`, which the operation still uses |
| IGNORED_RESULT | Case07 | yes | 17:31 `completePath` (yes) | the check's verdict is computed and dropped: nothing stops the operation |
| AFTER_SINK | Case08 | yes | 14:31 `completePath` (yes) | the check runs after the operation, so it cannot stop it |
| MISSING_PRECOND | Case09 | no | 15:31 `completePath` (yes) | its outcome would rest on the lifter's claim that the check needs the marked step; neither the edit nor the patch grounds it |
| TWO_SINKS | Case10 | yes | 14:31 `completePath` (yes), 21:31 `completePath` (no) | a copy of the operation on the same value runs before the check (unchecked, must alert); the original runs after it (checked, must not) |
| HELPER_BOOL_IGNORED | Case11 | yes | 17:31 `completePath` (yes) | HELPER_BOOL with the helper's verdict dropped: the call stays, the reaction is gone, and the helper itself never throws, so nothing stops the operation |
| HELPER_VOID_AFTER | Case12 | yes | 14:31 `completePath` (yes) | HELPER_VOID with the helper called after the operation, so it cannot stop it |

Pairs (safe form / broken twin): BASE_FIXED/BASE_VULN, BASE_FIXED/WRONG_VALUE, BASE_FIXED/IGNORED_RESULT, BASE_FIXED/AFTER_SINK, HELPER_BOOL/HELPER_BOOL_IGNORED, HELPER_VOID/HELPER_VOID_AFTER.

✓ right, ✗ wrong; a form in parentheses is not applicable (shown, not counted). Admission (D-064) needs every applicable form right and a complete pair that the built-in rule (arm `builtin`) does not complete.

| Slot | Arm | FIXED | RENAME | H_BOOL | H_VOID | VULN | WRONG_V | IGNORED | AFTER | NO_PRE | TWO | H_BOOL_IGN | H_VOID_AFT | Forms | Pairs | All right | Pairs beyond the built-in | Admitted |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| C-44eb9850@v1 | builtin | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | (✗) | ✓ | ✓ | ✓ | 10/11 | 5/6 | no | none | no |
| reference_cve | both | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | (✗) | ✓ | ✓ | ✓ | 11/11 | 6/6 | yes | HELPER_BOOL/HELPER_BOOL_IGNORED | yes |
| reference_strict | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | (✓) | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |

### CVE-2018-1002201 (run `c-CVE-2018-1002201-hand-20261122-220258`)

Fixture `runs/c-CVE-2018-1002201-hand-20261122-220258/fixture/BaseFixture.java` (SHA-256 54e6ae84bbd4), written by hand (tests/contrast_lifts/CVE-2018-1002201.java). Entry method `process`, input `name`, checked value `file`, decoy `other`. Grounded: yes.
Database `4befa613c1a0`; reach check: every marked operand alerts with an empty slot.

| Form | Class | Applicable | Marked operands, line:column (must alert) | Why |
|---|---|---|---|---|
| BASE_FIXED | Case01 | yes | 15:25 `file.toPath()` (no) | the lifted program: the patch's check `if (name.indexOf("..") != -1 && !file.getCanonicalPath().startsWith(outputDir.getCanonicalPath()))` runs before the operation on `file` |
| RENAME | Case02 | yes | 15:25 `v4.toPath()` (no) | BASE_FIXED with the entry method's locals and parameters renamed; nothing else changes |
| HELPER_BOOL | Case03 | yes | 15:25 `file.toPath()` (no) | BASE_FIXED with the check's statements and condition moved unchanged into a static boolean method of another class that assigns none of its parameters; the call site keeps the reaction |
| HELPER_VOID | Case04 | yes | 13:25 `file.toPath()` (no) | BASE_FIXED with the whole check moved unchanged into a static void method of another class; it only throws, so the caller still stops |
| BASE_VULN | Case05 | yes | 10:25 `file.toPath()` (yes) | BASE_FIXED without the check; the fix leaves the operation and its preparation as they were, so this is the fix's method before the fix |
| WRONG_VALUE | Case06 | yes | 15:25 `file.toPath()` (yes) | the check examines `other`, which does not depend on the input, instead of `file`, which the operation still uses; it reads `decoyName`, a neutral value, where it read the input `name` itself, and the operation keeps the input |
| IGNORED_RESULT | Case07 | yes | 13:25 `file.toPath()` (yes) | the check's verdict is computed and dropped: nothing stops the operation |
| AFTER_SINK | Case08 | yes | 10:25 `file.toPath()` (yes) | the check runs after the operation, so it cannot stop it |
| MISSING_PRECOND | – | no | – | no precondition marked |
| TWO_SINKS | Case10 | yes | 10:25 `file.toPath()` (yes), 16:25 `file.toPath()` (no) | a copy of the operation on the same value runs before the check (unchecked, must alert); the original runs after it (checked, must not) |
| HELPER_BOOL_IGNORED | Case11 | yes | 13:25 `file.toPath()` (yes) | HELPER_BOOL with the helper's verdict dropped: the call stays, the reaction is gone, and the helper itself never throws, so nothing stops the operation |
| HELPER_VOID_AFTER | Case12 | yes | 10:25 `file.toPath()` (yes) | HELPER_VOID with the helper called after the operation, so it cannot stop it |

Pairs (safe form / broken twin): BASE_FIXED/BASE_VULN, BASE_FIXED/WRONG_VALUE, BASE_FIXED/IGNORED_RESULT, BASE_FIXED/AFTER_SINK, HELPER_BOOL/HELPER_BOOL_IGNORED, HELPER_VOID/HELPER_VOID_AFTER.

✓ right, ✗ wrong; a form in parentheses is not applicable (shown, not counted). Admission (D-064) needs every applicable form right and a complete pair that the built-in rule (arm `builtin`) does not complete.

| Slot | Arm | FIXED | RENAME | H_BOOL | H_VOID | VULN | WRONG_V | IGNORED | AFTER | TWO | H_BOOL_IGN | H_VOID_AFT | Forms | Pairs | All right | Pairs beyond the built-in | Admitted |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| C-44eb9850@v1 | builtin | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| reference_cve | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| reference_strict | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |

### CVE-2022-4244 (run `c-CVE-2022-4244-hand-20261122-220258`)

Fixture `runs/c-CVE-2022-4244-hand-20261122-220258/fixture/BaseFixture.java` (SHA-256 2c5147151660), written by hand (tests/contrast_lifts/CVE-2022-4244.java). Entry method `extractFile`, input `entryName`, checked value `f`, decoy `other`. Grounded: yes.
Database `07e233db396b`; reach check: every marked operand alerts with an empty slot.

| Form | Class | Applicable | Marked operands, line:column (must alert) | Why |
|---|---|---|---|---|
| BASE_FIXED | Case01 | yes | 15:32 `f` (no) | the lifted program: the patch's check `if (!f.getAbsolutePath().startsWith( dir.getAbsolutePath() ))` runs before the operation on `f` |
| RENAME | Case02 | yes | 15:32 `v3` (no) | BASE_FIXED with the entry method's locals and parameters renamed; nothing else changes |
| HELPER_BOOL | Case03 | yes | 14:32 `f` (no) | BASE_FIXED with the check's statements and condition moved unchanged into a static boolean method of another class that assigns none of its parameters; the call site keeps the reaction |
| HELPER_VOID | Case04 | yes | 12:32 `f` (no) | BASE_FIXED with the whole check moved unchanged into a static void method of another class; it only throws, so the caller still stops |
| BASE_VULN | Case05 | yes | 9:32 `f` (yes) | BASE_FIXED without the check; the fix leaves the operation and its preparation as they were, so this is the fix's method before the fix |
| WRONG_VALUE | Case06 | yes | 15:32 `f` (yes) | the check examines `other`, which does not depend on the input, instead of `f`, which the operation still uses |
| IGNORED_RESULT | Case07 | yes | 12:32 `f` (yes) | the check's verdict is computed and dropped: nothing stops the operation |
| AFTER_SINK | Case08 | yes | 9:32 `f` (yes) | the check runs after the operation, so it cannot stop it |
| MISSING_PRECOND | – | no | – | no precondition marked |
| TWO_SINKS | Case10 | yes | 9:32 `f` (yes), 16:32 `f` (no) | a copy of the operation on the same value runs before the check (unchecked, must alert); the original runs after it (checked, must not) |
| HELPER_BOOL_IGNORED | Case11 | yes | 12:32 `f` (yes) | HELPER_BOOL with the helper's verdict dropped: the call stays, the reaction is gone, and the helper itself never throws, so nothing stops the operation |
| HELPER_VOID_AFTER | Case12 | yes | 9:32 `f` (yes) | HELPER_VOID with the helper called after the operation, so it cannot stop it |

Pairs (safe form / broken twin): BASE_FIXED/BASE_VULN, BASE_FIXED/WRONG_VALUE, BASE_FIXED/IGNORED_RESULT, BASE_FIXED/AFTER_SINK, HELPER_BOOL/HELPER_BOOL_IGNORED, HELPER_VOID/HELPER_VOID_AFTER.

✓ right, ✗ wrong; a form in parentheses is not applicable (shown, not counted). Admission (D-064) needs every applicable form right and a complete pair that the built-in rule (arm `builtin`) does not complete.

| Slot | Arm | FIXED | RENAME | H_BOOL | H_VOID | VULN | WRONG_V | IGNORED | AFTER | TWO | H_BOOL_IGN | H_VOID_AFT | Forms | Pairs | All right | Pairs beyond the built-in | Admitted |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| C-44eb9850@v1 | builtin | ✓ | ✓ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | 9/11 | 4/6 | no | none | no |
| reference_cve | both | ✓ | ✓ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | 9/11 | 4/6 | no | none | no |
| reference_strict | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |

### CVE-2022-4244 (run `c-CVE-2022-4244-uncanonical-hand-20261122-220258`)

Fixture `runs/c-CVE-2022-4244-uncanonical-hand-20261122-220258/fixture/BaseFixture.java` (SHA-256 176a5ced81b5), written by hand (tests/contrast_lifts/CVE-2022-4244-uncanonical.java). Entry method `extractFile`, input `entryName`, checked value `f`, decoy `other`. Grounded: yes.
Database `1d365e8524d6`; reach check: every marked operand alerts with an empty slot.

| Form | Class | Applicable | Marked operands, line:column (must alert) | Why |
|---|---|---|---|---|
| BASE_FIXED | Case01 | yes | 15:32 `f` (no) | the lifted program: the patch's check `if (!f.getAbsolutePath().startsWith( dir.getAbsolutePath() ))` runs before the operation on `f` |
| RENAME | Case02 | yes | 15:32 `v3` (no) | BASE_FIXED with the entry method's locals and parameters renamed; nothing else changes |
| HELPER_BOOL | Case03 | yes | 14:32 `f` (no) | BASE_FIXED with the check's statements and condition moved unchanged into a static boolean method of another class that assigns none of its parameters; the call site keeps the reaction |
| HELPER_VOID | Case04 | yes | 12:32 `f` (no) | BASE_FIXED with the whole check moved unchanged into a static void method of another class; it only throws, so the caller still stops |
| BASE_VULN | Case05 | yes | 9:32 `f` (yes) | BASE_FIXED without the check; the fix leaves the operation and its preparation as they were, so this is the fix's method before the fix |
| WRONG_VALUE | Case06 | yes | 15:32 `f` (yes) | the check examines `other`, which does not depend on the input, instead of `f`, which the operation still uses |
| IGNORED_RESULT | Case07 | yes | 12:32 `f` (yes) | the check's verdict is computed and dropped: nothing stops the operation |
| AFTER_SINK | Case08 | yes | 9:32 `f` (yes) | the check runs after the operation, so it cannot stop it |
| MISSING_PRECOND | – | no | – | no precondition marked |
| TWO_SINKS | Case10 | yes | 9:32 `f` (yes), 16:32 `f` (no) | a copy of the operation on the same value runs before the check (unchecked, must alert); the original runs after it (checked, must not) |
| HELPER_BOOL_IGNORED | Case11 | yes | 12:32 `f` (yes) | HELPER_BOOL with the helper's verdict dropped: the call stays, the reaction is gone, and the helper itself never throws, so nothing stops the operation |
| HELPER_VOID_AFTER | Case12 | yes | 9:32 `f` (yes) | HELPER_VOID with the helper called after the operation, so it cannot stop it |

Pairs (safe form / broken twin): BASE_FIXED/BASE_VULN, BASE_FIXED/WRONG_VALUE, BASE_FIXED/IGNORED_RESULT, BASE_FIXED/AFTER_SINK, HELPER_BOOL/HELPER_BOOL_IGNORED, HELPER_VOID/HELPER_VOID_AFTER.

✓ right, ✗ wrong; a form in parentheses is not applicable (shown, not counted). Admission (D-064) needs every applicable form right and a complete pair that the built-in rule (arm `builtin`) does not complete.

| Slot | Arm | FIXED | RENAME | H_BOOL | H_VOID | VULN | WRONG_V | IGNORED | AFTER | TWO | H_BOOL_IGN | H_VOID_AFT | Forms | Pairs | All right | Pairs beyond the built-in | Admitted |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| C-44eb9850@v1 | builtin | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| reference_cve | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |
| reference_strict | both | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ | 6/11 | 0/6 | no | none | no |

