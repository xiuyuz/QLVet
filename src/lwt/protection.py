"""Stage 6's protection slot on a target (docs/STAGE6_PROTOCOL.md §2, §4; D-064).

A learned entry defines `recognizes(Expr c, Expr v, DataFlow::Node node)` and `prerequisites(Expr c, Expr v,
DataFlow::Node node)` and nothing named `isContainmentGuarded`; this module generates the slot predicate around it
(`slot_library`, design review S6-013), so the "learned, no conditions" arm is the same wrapper without the
prerequisites call and needs no edit of the agent's code. Stored Stage 5 components and the hand-written rule define
`isContainmentGuarded` themselves and are installed as they are. This module also

- combines up to two slot libraries, each in its own QL module so their helper predicates cannot clash (`combine`);
- builds D-085's extension from the built-in arm's slot library and the learned arm's: CodeQL's built-in rule OR the
  stored entry, prerequisites kept, the entry enabled only within D-085's scope (`extension_library`, `SCOPE`), or
  everywhere (the unscoped union, an ablation); with candidate A, every eligible stored entry, each so;
- installs a slot library into a factored query, freezing the result (`install`);
- decides an offer without the fix diff or labels (protocol §2 Offer; design review S6-007): eligibility by one
  actual call of the protected operation with its operand type in the target's vulnerable version
  (`operation_present`), the top-ranked eligible entry alone (`select`), and the historical consistency check against
  the slot `none()` on the vulnerable version (`consistency`).

Nothing here names a bug type.
"""

from __future__ import annotations

import re
import tempfile
from collections.abc import Callable, Sequence
from pathlib import Path

from lwt.components import PREDICATE
from lwt.refine_run import Case, assemble

_IMPORT = re.compile(r"^\s*(?:private\s+)?import\s+[^\n]+$", re.M)


def _split_imports(code: str) -> tuple[list[str], str]:
    imports = [m.group(0).strip() for m in _IMPORT.finditer(code)]
    return imports, _IMPORT.sub("", code).strip() + "\n"


def combine(entries: Sequence[str]) -> str:
    """One slot library from ENTRIES (1 or 2 entry libraries): their imports hoisted and de-duplicated, each body in
    module E<i>, and the slot predicate as the disjunction of the entries' predicates."""
    if not entries:
        raise ValueError("no entry to install")
    imports, bodies = [], []
    for i, code in enumerate(entries, 1):
        imps, body = _split_imports(code)
        imports += [x for x in imps if x not in imports]
        bodies.append(f"module E{i} {{\n{body}}}\n")
    disjuncts = "\n  or\n".join(f"  E{i}::{PREDICATE}(node)" for i in range(1, len(entries) + 1))
    return ("\n".join(imports) + "\n\n" + "\n".join(bodies)
            + f"\npredicate {PREDICATE}(DataFlow::Node node) {{\n{disjuncts}\n}}\n")


REQUIRED_IMPORTS = ("import java", "import semmle.code.java.dataflow.DataFlow")


def _entry_slot(conditions: bool = True, scope: str = "", module: str = "E1") -> str:
    """The slot predicate around MODULE's entry: its prerequisites unless not CONDITIONS, and SCOPE's extra conjunct
    over (c, v, node), if any."""
    cond = f" and {module}::prerequisites(c, v, node)" if conditions else ""
    return f"exists(Expr c, Expr v | {module}::recognizes(c, v, node){cond}{scope})"


def slot_library(entry: str, *, conditions: bool = True) -> str:
    """The slot library for a learned ENTRY: its imports hoisted (with java and DataFlow ensured), its body in module
    E1, and the slot predicate `exists(c, v | E1::recognizes(c, v, node) and E1::prerequisites(c, v, node))`; without
    CONDITIONS, the prerequisites call is left out (the "learned, no conditions" arm)."""
    imports, body = _split_imports(entry)
    imports = [*imports, *(x for x in REQUIRED_IMPORTS if x not in imports)]
    return ("\n".join(imports) + f"\n\nmodule E1 {{\n{body}}}\n\npredicate {PREDICATE}(DataFlow::Node node) {{\n"
            f"  {_entry_slot(conditions)}\n}}\n")


# D-085's scope, in QL: where the stored entry may add to the built-in rule. Decided from the program alone (no name of a
# variant, family, file or CVE), on the entry's own binding of the check `c`, the checked value `v` and the node it
# protects, of which it only removes nodes (D-086, with reviews V2-005 to V2-014).
SCOPE = """/**
 * The stored entry's scope (D-085, D-086): the program shows the checked value tested in a boolean helper whose
 * returned value decides where that value is used after the call. The scope keeps a node the entry protects
 * (`recognizes(c, v, node)` with its prerequisites) and never adds one; it keeps `node` when all of these hold:
 * - a call of a method `m` returning boolean (or Boolean) passes in its argument `i` the checked value `v` (`v` is that
 *   argument, or `m`'s parameter `i` on entry); the call has one possible target (`m` is static, private or final, its
 *   class is final, or nothing overrides it), and `m` never assigns to that parameter (`passes`);
 * - a check in `m` decides the value `m` returns (`decides`): the entry's own check `c` or, for an entry that binds
 *   the check to the helper's call, a call in `m` (never a compound expression such as `verify ? check : true`) that
 *   reads parameter `i`. Every return yields that check's own value, or a constant on a branch the check decides, so
 *   `m` returns its passing value `pass` only where the check held; an equality of the same resolved candidate with
 *   the same root (`equals` either way round, or `Objects.equals`) may also return `pass` where it holds
 *   (`if (c.equals(root)) return true;`, or `c.equals(root) || check`);
 * - the check is a prefix test (`startsWith`) of a resolved candidate (`examinesResolved`): its receiver, never its
 *   argument, derives through conversions and straight-line local copies from `File.getCanonicalPath`,
 *   `File.getCanonicalFile`, `Path.toRealPath` or `Path.normalize` of parameter `i` (as in
 *   `f.getCanonicalFile().getAbsolutePath()`), or from parameter `i` while this call passes in a value resolved
 *   where it is computed; a bare `getAbsolutePath`, `getAbsoluteFile` or `toAbsolutePath` of an unresolved value
 *   keeps `..` and is no check, and neither is a relative path made absolute after `normalize`;
 * - `node` reads the value the call was passed, on every path: the argument's own SSA definition, or a straight-line
 *   local copy of it or of the path it denotes in another form or its parent, such as `final File dir =
 *   f.getParentFile();` (`holdsArgument`), in a block that runs only where the call returned `pass` (`returned`: the
 *   call, a local holding its value, or `Boolean.TRUE.equals` / `Boolean.FALSE.equals` of it, decides the block).
 * A barrier kept there stops only a value that passed the helper's check: an operation the failing path also reaches
 * still gets the unchecked value through that path. Everything else, the check's own reads among them, keeps the
 * built-in rule's protection alone.
 */
private module Scope {
  /** `e` is `value`, or reads a local whose one reaching definition assigns `value`. */
  bindingset[e, value]
  private predicate holds(Expr e, Expr value) {
    e = value
    or
    exists(ScopeSsa::SsaExplicitUpdate d | d.getDefiningExpr().(VariableAssign).getSource() = value and e = d.getAUse())
  }

  /** `e` is the boolean constant `b`: a literal, or `Boolean.TRUE` or `Boolean.FALSE`. */
  private predicate constant(Expr e, boolean b) {
    b = e.(BooleanLiteral).getBooleanValue()
    or
    exists(Field f | f = e.(FieldAccess).getField() and f.getDeclaringType().hasQualifiedName("java.lang", "Boolean") |
      f.hasName("TRUE") and b = true
      or
      f.hasName("FALSE") and b = false
    )
  }

  /**
   * `chk`, a check in the method `m` that `call` calls, decides that `m` returns `pass` only where `chk` held: every
   * return of `m` yields the other value as a constant, `pass` as a constant in a block `chk` controls when true, or
   * `chk`'s own value (then `pass` is true); and some return can yield `pass`. An equality of the same resolved
   * candidate with the same root (`sameEquality`, with the candidate `call` passes in argument `i`) may justify one
   * more passing return: `pass` as a constant in a block it controls when true, or `eq || chk` (then `pass` is true;
   * reviews V2-018, V2-021).
   */
  bindingset[chk, call, i]
  private predicate decides(Expr chk, MethodCall call, int i, boolean pass) {
    exists(Method m | m = call.getMethod().getSourceDeclaration() and m = chk.getEnclosingCallable() |
      pass = [true, false] and
      forall(ReturnStmt r | r.getEnclosingCallable() = m |
        constant(r.getResult(), pass.booleanNot())
        or
        constant(r.getResult(), pass) and chk.(ScopeGuards::Guard).controls(r.getBasicBlock(), true)
        or
        constant(r.getResult(), pass) and
        exists(MethodCall eq |
          sameEquality(eq, chk, call, i) and eq.(ScopeGuards::Guard).controls(r.getBasicBlock(), true)
        )
        or
        pass = true and holds(r.getResult(), chk)
        or
        pass = true and
        exists(OrLogicalExpr either, MethodCall eq | either = r.getResult() and sameEquality(eq, chk, call, i) |
          either.getAnOperand() = eq and either.getAnOperand() = chk
        )
      ) and
      exists(ReturnStmt r | r.getEnclosingCallable() = m |
        constant(r.getResult(), pass)
        or
        pass = true and holds(r.getResult(), chk)
        or
        pass = true and r.getResult().(OrLogicalExpr).getAnOperand() = chk
      )
    )
  }

  /**
   * `r` resolves the path `q` denotes: `java.io.File`'s `getCanonicalPath` or `getCanonicalFile`, or
   * `java.nio.file.Path`'s `toRealPath` or `normalize` (a method of that name elsewhere is no resolution).
   */
  private predicate resolves(MethodCall r, Expr q) {
    q = r.getQualifier() and
    (
      r.getMethod().getDeclaringType() instanceof TypeFile and
      r.getMethod().hasName(["getCanonicalPath", "getCanonicalFile"])
      or
      r.getMethod().getDeclaringType() instanceof TypePath and r.getMethod().hasName(["toRealPath", "normalize"])
    )
  }

  /** `e` makes the path it is called on absolute, putting the working directory before a relative one. */
  private predicate absolutizes(MethodCall e) {
    e.getMethod().getDeclaringType() instanceof TypeFile and
    e.getMethod().hasName(["getAbsoluteFile", "getAbsolutePath"])
    or
    e.getMethod().getDeclaringType() instanceof TypePath and e.getMethod().hasName("toAbsolutePath")
  }

  /**
   * One step from `e` back to the value it is derived from: the same path in another form or its parent (`inside`:
   * never a child, as in `new File(dir, child)`, `Paths.get(base, child)` or `resolve`), or the one definition of the
   * local `e` reads (a straight-line copy; a join is never looked through). Each `e` has one such value at most, so the
   * steps from a value form one chain.
   */
  private predicate derivedStep(Expr e, Expr prior) {
    inside(e, prior)
    or
    exists(ScopeSsa::SsaExplicitUpdate d | e = d.getAUse() and prior = d.getDefiningExpr().(VariableAssign).getSource())
  }

  /** `t`, a prefix test or an equality, lies in a method that a boolean helper call targets (`passes`). */
  private predicate helperTest(MethodCall t) {
    exists(Method m | passes(_, m, _, _) and t.getEnclosingCallable() = m) and
    (t.getMethod().hasName("startsWith") or equality(t, _, _))
  }

  /**
   * The values whose chains the scope follows (so that it does no work beyond the helper calls it judges): what a
   * boolean helper call passes, what a prefix test or an equality in such a helper compares, and the parts a followed
   * root is built from (`r + sep`, `r.concat(sep)`, a ternary's branches, a local's definitions at a join or `+=`).
   */
  private predicate seed(Expr e) {
    exists(MethodCall call, int i | passes(call, _, i, _) and e = call.getArgument(i))
    or
    exists(MethodCall t | helperTest(t) |
      t.getMethod().hasName("startsWith") and (e = t.getQualifier() or e = t.getArgument(0))
      or
      equality(t, e, _)
      or
      equality(t, _, e)
    )
    or
    exists(Expr x | followed(x) |
      e = x.(AddExpr).getLeftOperand()
      or
      x.(MethodCall).getMethod().hasQualifiedName("java.lang", "String", "concat") and e = x.(MethodCall).getQualifier()
      or
      e = x.(ConditionalExpr).getTrueExpr()
      or
      e = x.(ConditionalExpr).getFalseExpr()
    )
    or
    exists(ScopeSsa::SsaVariable s, ScopeSsa::SsaExplicitUpdate d |
      followed(s.getAUse()) and (d = s or d = s.(ScopeSsa::SsaPhiNode).getAPhiInput())
    |
      e = d.getDefiningExpr().(VariableAssign).getSource() or e = d.getDefiningExpr().(AssignAddExpr).getDest()
    )
  }

  /** `x` lies on the chain of a `seed`. */
  private predicate followed(Expr x) { seed(x) or exists(Expr y | followed(y) and derivedStep(y, x)) }

  /**
   * `x`, a followed value, denotes a definitely absolute path: made absolute (`absolutizes`), canonical or real,
   * perhaps converted or normalized since (review V2-020).
   */
  private predicate absoluteAt(Expr x) {
    followed(x) and
    (
      absolutizes(x)
      or
      resolves(x, _) and not x.(MethodCall).getMethod().hasName("normalize")
      or
      exists(Expr prior | derivedStep(x, prior) and absoluteAt(prior))
    )
  }

  /**
   * `x`, a followed value, denotes a resolved path (`absolute` when it is definitely absolute): a call that resolves a
   * path (`resolves`), or derived from one keeping the resolution. After a `normalize` of a path that may be relative,
   * no call may make the path absolute, which would put the working directory before a `..` that `normalize` left
   * (`Paths.get(".", "../x").normalize().toAbsolutePath()` is `/cwd/../x`).
   */
  private predicate resolvedAt(Expr x, boolean absolute) {
    followed(x) and
    (
      resolves(x, _) and
      (
        if x.(MethodCall).getMethod().hasName("normalize") and not absoluteAt(x.(MethodCall).getQualifier())
        then absolute = false
        else absolute = true
      )
      or
      not resolves(x, _) and
      exists(Expr prior, boolean a | derivedStep(x, prior) and resolvedAt(prior, a) |
        a = true and absolute = true
        or
        a = false and not absolutizes(x) and absolute = false
      )
    )
  }

  /** `x`, a followed value, derives from parameter `p`'s value; `kept` when no step on the way makes it absolute. */
  private predicate fromParameter(Expr x, Parameter p, boolean kept) {
    followed(x) and
    (
      exists(ScopeSsa::SsaImplicitInit init | init.isParameterDefinition(p) and x = init.getAUse()) and kept = true
      or
      exists(Expr prior, boolean k | derivedStep(x, prior) and fromParameter(prior, p, k) |
        if absolutizes(x) then kept = false else kept = k
      )
    )
  }

  /**
   * `e` denotes a resolved form of parameter `p`'s value: on the chain from `e` to `p`, a call resolves the path, as in
   * `f.getCanonicalFile().getAbsolutePath()` or a local `c = f.getCanonicalFile()` read in `c.getAbsolutePath()`; a
   * bare `getAbsolutePath`, `getAbsoluteFile` or `toAbsolutePath` of an unresolved value is no resolution.
   */
  private predicate resolvedFrom(Expr e, Parameter p) { resolvedAt(e, _) and fromParameter(e, p, _) }

  /** `x` is a resolved form of `p`, perhaps with something appended (a separator): `x + sep` or `x.concat(sep)`. */
  private predicate rootForm(Expr x, Parameter p) {
    resolvedFrom(x, p)
    or
    resolvedFrom(x.(AddExpr).getLeftOperand(), p)
    or
    x.(MethodCall).getMethod().hasQualifiedName("java.lang", "String", "concat") and
    resolvedFrom(x.(MethodCall).getQualifier(), p)
  }

  /** The SSA definition `d` holds a root form of `p`: assigned one (`root = r + sep`), or `+=` something on one. */
  private predicate rootDefinition(ScopeSsa::SsaVariable d, Parameter p) {
    rootForm(d.(ScopeSsa::SsaExplicitUpdate).getDefiningExpr().(VariableAssign).getSource(), p)
    or
    exists(AssignAddExpr add | add = d.(ScopeSsa::SsaExplicitUpdate).getDefiningExpr() | resolvedFrom(add.getDest(), p))
  }

  /** `x` lies on the chain of `a`, a prefix test's argument in a helper. */
  private predicate rootChain(Expr a, Expr x) {
    exists(MethodCall sw | helperTest(sw) and sw.getMethod().hasName("startsWith") and a = sw.getArgument(0)) and
    x = a
    or
    exists(Expr y | rootChain(a, y) and derivedStep(y, x))
  }

  /**
   * `a`, a prefix test's argument, is a resolved form of `p` with or without a separator appended, written there or in
   * a local's one definition, or a choice between such forms: `root.endsWith(sep) ? root : root + sep`, or a local
   * whose every reaching definition is one (`if (!root.endsWith(sep)) root = root + sep;`, or `root += sep`).
   */
  private predicate rootOf(Expr a, Parameter p) {
    exists(Expr x | rootChain(a, x) |
      rootForm(x, p)
      or
      rootForm(x.(ConditionalExpr).getTrueExpr(), p) and rootForm(x.(ConditionalExpr).getFalseExpr(), p)
    )
    or
    exists(ScopeSsa::SsaVariable s | rootChain(a, a) and a = s.getAUse() |
      rootDefinition(s, p)
      or
      forex(ScopeSsa::SsaVariable input | input = s.(ScopeSsa::SsaPhiNode).getAPhiInput() | rootDefinition(input, p))
    )
  }

  /** `e` is a compile-time constant or a field read (as `File.separator`), perhaps held in a straight-line local. */
  private predicate settled(Expr e) {
    e instanceof CompileTimeConstantExpr
    or
    e instanceof FieldRead
    or
    exists(ScopeSsa::SsaExplicitUpdate d | e = d.getAUse() and settled(d.getDefiningExpr().(VariableAssign).getSource()))
  }

  /** `x` is the whole of parameter `p`'s value in some form, resolved or not, never a parent of it (`whole`). */
  private predicate wholeFrom(Expr x, Parameter p) { fromParameter(x, p, _) and whole(x) }

  /** `x` is `p`'s whole value (`wholeFrom`), perhaps with something settled appended: `x + sep` or `x.concat(sep)`. */
  private predicate rootFormFrom(Expr x, Parameter p) {
    wholeFrom(x, p)
    or
    wholeFrom(x.(AddExpr).getLeftOperand(), p) and settled(x.(AddExpr).getRightOperand())
    or
    x.(MethodCall).getMethod().hasQualifiedName("java.lang", "String", "concat") and
    wholeFrom(x.(MethodCall).getQualifier(), p) and settled(x.(MethodCall).getArgument(0))
  }

  /** The SSA definition `d` holds a root form of `p` (`rootFormFrom`), `+=` something settled on one, or `p`'s value. */
  private predicate rootDefinitionFrom(ScopeSsa::SsaVariable d, Parameter p) {
    rootFormFrom(d.(ScopeSsa::SsaExplicitUpdate).getDefiningExpr().(VariableAssign).getSource(), p)
    or
    exists(AssignAddExpr add | add = d.(ScopeSsa::SsaExplicitUpdate).getDefiningExpr() |
      wholeFrom(add.getDest(), p) and settled(add.getRhs())
    )
    or
    d.(ScopeSsa::SsaImplicitInit).isParameterDefinition(p)
  }

  /** `x` lies on the chain of `a`, a prefix test's argument in a helper, and no step from `a` to it takes a parent. */
  private predicate rootChainWhole(Expr a, Expr x) {
    rootChain(a, a) and x = a
    or
    exists(Expr y | rootChainWhole(a, y) and derivedStep(y, x) and not parentStep(y))
  }

  /**
   * `a`, a prefix test's argument, compares with a root that is parameter `p`'s whole value, resolved or not, with
   * nothing but something settled appended: the forms `rootOf` accepts, without its resolution and never through a
   * parent (review V2-027).
   */
  private predicate rootParameter(Expr a, Parameter p) {
    exists(Expr x | rootChainWhole(a, x) |
      rootFormFrom(x, p)
      or
      rootFormFrom(x.(ConditionalExpr).getTrueExpr(), p) and rootFormFrom(x.(ConditionalExpr).getFalseExpr(), p)
    )
    or
    exists(ScopeSsa::SsaVariable s | rootChain(a, a) and a = s.getAUse() |
      rootDefinitionFrom(s, p)
      or
      forex(ScopeSsa::SsaVariable input | input = s.(ScopeSsa::SsaPhiNode).getAPhiInput() |
        rootDefinitionFrom(input, p)
      )
    )
  }

  /** `sw`, a prefix test (`startsWith`), is `chk` or a part of it. */
  bindingset[chk]
  private predicate prefixTest(MethodCall sw, Expr chk) {
    (sw = chk or sw.getParent+() = chk) and sw.getMethod().hasName("startsWith")
  }

  /**
   * `e`, in the helper `call` calls, denotes the candidate `call` passes in argument `i`, resolved: resolved in the
   * helper, or derived from parameter `i` while `call`, at this call site, passes in a value resolved where it is
   * computed (when that value may be relative, the helper must not make the path absolute).
   */
  bindingset[call, i]
  private predicate resolvedCandidate(Expr e, MethodCall call, int i) {
    exists(Parameter p | p = call.getMethod().getSourceDeclaration().getParameter(i) |
      resolvedFrom(e, p)
      or
      resolvedAt(call.getArgument(i), true) and fromParameter(e, p, _)
      or
      resolvedAt(call.getArgument(i), false) and fromParameter(e, p, true)
    )
  }

  /**
   * `chk`, the check of the helper `call` calls, tests with a prefix test the resolved candidate `call` passes in
   * argument `i` (review V2-017): the test's receiver, never its argument (the root), is `resolvedCandidate`.
   */
  bindingset[call, chk, i]
  private predicate examinesResolved(MethodCall call, Expr chk, int i) {
    exists(MethodCall sw | prefixTest(sw, chk) and resolvedCandidate(sw.getQualifier(), call, i))
  }

  /** `eq` tests the equality of `a` and `b`: `a.equals(b)`, or `Objects.equals(a, b)`. */
  private predicate equality(MethodCall eq, Expr a, Expr b) {
    eq.getMethod().hasName("equals") and eq.getNumArgument() = 1 and a = eq.getQualifier() and b = eq.getArgument(0)
    or
    eq.getMethod().hasQualifiedName("java.util", "Objects", "equals") and a = eq.getArgument(0) and
    b = eq.getArgument(1)
  }

  /** `e` takes the parent of the path it is called on: a JDK `getParentFile` or `getParent` (an `inside` step). */
  private predicate parentStep(Expr e) {
    inside(e, _) and e.(MethodCall).getMethod().hasName(["getParentFile", "getParent"])
  }

  /**
   * `x`, a followed value, denotes the whole path its chain starts from: no step on the chain from `x` back takes a
   * parent (`parentStep`), only conversions to another form and straight-line copies (review V2-022).
   */
  private predicate whole(Expr x) {
    followed(x) and
    not parentStep(x) and
    (
      not derivedStep(x, _)
      or
      exists(Expr prior | derivedStep(x, prior) and whole(prior))
    )
  }

  /**
   * `eq` compares the same resolved candidate and root that `chk`'s prefix test compares at the call `call` (V2-018,
   * V2-021): one operand the candidate `call` passes in argument `i` (`resolvedCandidate`, so a resolution made at the
   * call site counts), the other a resolved form of the parameter the test's root comes from, in either order and in
   * any form (File, Path or String). Each operand is the whole path, never a parent of it (`whole`, review V2-022): an
   * equality of the two parents accepts a sibling of the root, and one of the candidate with the root's parent accepts
   * that parent; a parent of the candidate alone, though stricter, is left out too, for one plain rule.
   */
  bindingset[chk, call, i]
  private predicate sameEquality(MethodCall eq, Expr chk, MethodCall call, int i) {
    eq.getEnclosingCallable() = chk.getEnclosingCallable() and
    exists(MethodCall sw, Parameter root, Expr a, Expr b |
      prefixTest(sw, chk) and
      resolvedCandidate(sw.getQualifier(), call, i) and
      rootOf(sw.getArgument(0), root) and
      equality(eq, a, b) and
      whole(a) and
      whole(b)
    |
      resolvedCandidate(a, call, i) and resolvedFrom(b, root)
      or
      resolvedFrom(a, root) and resolvedCandidate(b, call, i)
    )
  }

  /** `chk`, a call in `m`, reads `m`'s parameter `i` (local taint). */
  bindingset[m, i]
  private predicate readsParameter(MethodCall chk, Method m, int i) {
    exists(Expr e |
      ScopeTaint::TaintTracking::localTaint(DataFlow::parameterNode(m.getParameter(i)), DataFlow::exprNode(e)) and
      e.getParent*() = chk and
      chk.getEnclosingCallable() = m
    )
  }

  /** A call of `m` has one possible target. */
  private predicate oneTarget(Method m) {
    m.isStatic() or m.isPrivate() or m.isFinal() or m.getDeclaringType().isFinal() or not exists(Method o | o.overrides(m))
  }

  /** `call` calls `m`, which returns boolean, passing in argument `i` the checked value `v`. */
  private predicate passes(MethodCall call, Method m, int i, Expr v) {
    m = call.getMethod().getSourceDeclaration() and
    m.getReturnType() instanceof BooleanType and
    oneTarget(m) and
    not exists(Assignment a | a.getDest() = m.getParameter(i).getAnAccess()) and
    (
      v = call.getArgument(i)
      or
      exists(ScopeSsa::SsaImplicitInit init | init.isParameterDefinition(m.getParameter(i)) and v = init.getAUse())
    )
  }

  /** Where `bb` runs, `call` returned `pass`: the call, a local holding it, or `Boolean.TRUE/FALSE.equals` of it decides. */
  bindingset[call, pass]
  private predicate returned(MethodCall call, boolean pass, BasicBlock bb) {
    call.(ScopeGuards::Guard).controls(bb, pass)
    or
    exists(MethodCall eq, Field f, boolean held |
      eq.getMethod().hasName("equals") and
      f = eq.getQualifier().(FieldAccess).getField() and
      f.getDeclaringType().hasQualifiedName("java.lang", "Boolean") and
      (f.hasName("TRUE") and held = pass or f.hasName("FALSE") and held = pass.booleanNot()) and
      holds(eq.getArgument(0), call) and
      eq.(ScopeGuards::Guard).controls(bb, held)
    )
  }

  /**
   * `e` denotes the path `q` denotes in another form (a File, a Path or its name as a String), or its parent: a JDK
   * conversion of `q`, or `Paths.get`, `Path.of` or `new File` of the name `q` alone.
   */
  private predicate inside(Expr e, Expr q) {
    exists(MethodCall mc | mc = e and q = mc.getQualifier() |
      mc.getMethod().getDeclaringType() instanceof TypeFile and
      mc.getMethod().hasName(["toPath", "getAbsoluteFile", "getCanonicalFile", "getParentFile", "getPath",
            "getAbsolutePath", "getCanonicalPath", "toString", "getParent"])
      or
      mc.getMethod().getDeclaringType() instanceof TypePath and
      mc.getMethod().hasName(["toFile", "toAbsolutePath", "toRealPath", "normalize", "getParent", "toString"])
    )
    or
    exists(Call named | named = e and named.getNumArgument() = 1 and q = named.getArgument(0) |
      q.getType() instanceof TypeString and
      (
        named.(MethodCall).getMethod().hasQualifiedName("java.nio.file", "Paths", "get")
        or
        named.(MethodCall).getMethod().hasQualifiedName("java.nio.file", "Path", "of")
        or
        named.(ClassInstanceExpr).getConstructedType() instanceof TypeFile
      )
    )
  }

  /** `e` is `inner` or a path `inside` it. */
  bindingset[e]
  private predicate within(Expr e, Expr inner) { inside*(e, inner) }

  /**
   * `t`'s one definition holds `u`'s value or a path inside it: `T t = u;` or `t = u;`, a local copy (final or not), or
   * `t = u.getParentFile();` and the like (`within`).
   */
  private predicate copies(ScopeSsa::SsaVariable t, ScopeSsa::SsaVariable u) {
    within(t.(ScopeSsa::SsaExplicitUpdate).getDefiningExpr().(VariableAssign).getSource(), u.getAUse())
  }

  /** The SSA definition whose value `t` holds through straight-line local copies (a join is never looked through). */
  private ScopeSsa::SsaVariable origin(ScopeSsa::SsaVariable t) { copies*(t, result) and not copies(result, _) }

  /** `e` holds `arg`'s value on every path: both read SSA definitions of one origin. */
  bindingset[arg, e]
  private predicate holdsArgument(Expr arg, Expr e) {
    exists(ScopeSsa::SsaVariable a, ScopeSsa::SsaVariable b |
      arg = a.getAUse() and e = b.getAUse() and origin(a) = origin(b)
    )
  }

  /**
   * `e` names a child of `base` by compile-time constants alone, a path inside it: `new File(base, "c")`,
   * `Paths.get(base, "c", ...)`, `Path.of(base, "c", ...)` or `base.resolve("c")`.
   */
  private predicate constantChild(Expr e, Expr base) {
    exists(Call c | c = e and c.getNumArgument() >= 2 and base = c.getArgument(0) |
      (
        c.(ClassInstanceExpr).getConstructedType() instanceof TypeFile
        or
        c.(MethodCall).getMethod().hasQualifiedName("java.nio.file", "Paths", "get")
        or
        c.(MethodCall).getMethod().hasQualifiedName("java.nio.file", "Path", "of")
      ) and
      forall(Expr child | child = c.getAnArgument() and child != base | child instanceof CompileTimeConstantExpr)
    )
    or
    exists(MethodCall r | r = e and base = r.getQualifier() |
      r.getMethod().getDeclaringType() instanceof TypePath and
      r.getMethod().hasName("resolve") and
      r.getArgument(0) instanceof CompileTimeConstantExpr
    )
  }

  /** One step back on a root's chain: `derivedStep` without a parent (`parentStep`), or the base of a `constantChild`. */
  private predicate rootStep(Expr e, Expr prior) {
    derivedStep(e, prior) and not parentStep(e)
    or
    constantChild(e, prior)
  }

  /** `e` is an argument of a boolean helper call (`passes`), or lies on the chain back from one (`rootStep`). */
  private predicate argumentChain(Expr e) {
    exists(MethodCall call | passes(call, _, _, _) and e = call.getAnArgument())
    or
    exists(Expr x | argumentChain(x) and rootStep(x, e))
  }

  /** `s` starts the chain of `e`, which lies on an argument's chain: the last value `rootStep` reaches from `e`. */
  private predicate chainStart(Expr e, Expr s) {
    argumentChain(e) and
    (
      not rootStep(e, _) and s = e
      or
      exists(Expr prior | rootStep(e, prior) and chainStart(prior, s))
    )
  }

  /** `s` starts a trusted root: a read of a parameter's incoming value, a field read or a compile-time constant. */
  private predicate trustedStart(Expr s) {
    exists(ScopeSsa::SsaImplicitInit init | init.isParameterDefinition(_) and s = init.getAUse())
    or
    s instanceof FieldRead
    or
    s instanceof CompileTimeConstantExpr
  }

  /** `k` is what the chain starting at `s` starts from: the parameter or the field `s` reads, else `s` itself. */
  private predicate startKey(Expr s, Top k) {
    chainStart(_, s) and
    (
      exists(ScopeSsa::SsaImplicitInit init, Parameter p |
        init.isParameterDefinition(p) and s = init.getAUse() and k = p
      )
      or
      k = s.(FieldRead).getField()
      or
      not exists(ScopeSsa::SsaImplicitInit init | init.isParameterDefinition(_) and s = init.getAUse()) and
      not s instanceof FieldRead and
      k = s
    )
  }

  /**
   * `call` passes in argument `j` a trusted root (review V2-027): its chain (`rootStep`) starts at a read of a
   * parameter's incoming value, a field read or a compile-time constant (`trustedStart`), and not where the chain of
   * the candidate it passes in argument `i` starts, so never `isInside(f, f.getParentFile())` (`startKey`).
   */
  bindingset[call, i, j]
  private predicate trustedArgument(MethodCall call, int i, int j) {
    exists(Expr s, Top k | chainStart(call.getArgument(j), s) and trustedStart(s) and startKey(s, k) |
      not exists(Expr c | chainStart(call.getArgument(i), c) and startKey(c, k))
    )
  }

  /**
   * A containment check proves containment only in a trusted root (review V2-027): every prefix test of `chk`, in the
   * helper `call` calls, compares with a root that is one of the helper's parameters (`rootParameter`), and `call`
   * passes a trusted root there (`trustedArgument`). An equality that justifies a passing return compares with the
   * same parameter's value (`sameEquality`), so the requirement covers it too.
   */
  bindingset[call, i, chk]
  private predicate trustedRoot(MethodCall call, int i, Expr chk) {
    forex(MethodCall sw | prefixTest(sw, chk) |
      forex(int j | rootParameter(sw.getArgument(0), call.getMethod().getSourceDeclaration().getParameter(j)) |
        trustedArgument(call, i, j)
      )
    )
  }

  /** `chk`, in the method `call` calls with argument `i`, holds a prefix test: the test, or an expression around it. */
  private predicate checkCandidate(MethodCall call, int i, Expr chk) {
    exists(Method m, MethodCall sw |
      passes(call, m, i, _) and sw.getEnclosingCallable() = m and sw.getMethod().hasName("startsWith")
    |
      chk = sw or chk = sw.getParent+()
    )
  }

  /**
   * The judgment of a helper call, made once per call, argument and check rather than per protected node: `chk`
   * decides that the method `call` calls returns `pass` only where it held (`decides`), tests the resolved candidate
   * `call` passes in argument `i` (`examinesResolved`), and compares it with a trusted root (`trustedRoot`).
   */
  private predicate judged(MethodCall call, int i, Expr chk, boolean pass) {
    checkCandidate(call, i, chk) and
    decides(chk, call, i, pass) and
    examinesResolved(call, chk, i) and
    trustedRoot(call, i, chk)
  }

  /** The entry's check `c` of `v` keeps its protection of `node`. */
  bindingset[c, v, node]
  predicate inScope(Expr c, Expr v, DataFlow::Node node) {
    exists(MethodCall call, Method m, int i, Expr chk, boolean pass |
      passes(call, m, i, v) and
      judged(call, i, chk, pass) and
      (
        chk = c and c.getEnclosingCallable() = m
        or
        c = call and readsParameter(chk, m, i)
      ) and
      holdsArgument(call.getArgument(i), node.asExpr()) and
      returned(call, pass, node.asExpr().getBasicBlock())
    )
  }
}
"""
# What the scope reads besides java and DataFlow, imported privately under its own names, so that neither a host nor
# the stored entry sees any of it (an entry's own helper may share a name with one of these libraries'; review V2-009).
SCOPE_IMPORTS = ("private import semmle.code.java.controlflow.Guards as ScopeGuards",
                 "private import semmle.code.java.dataflow.SSA as ScopeSsa",
                 "private import semmle.code.java.dataflow.TaintTracking as ScopeTaint")


def _modules(learned: Sequence[str]) -> tuple[list[str], list[str]]:
    """The imports and the entry module of each learned arm's slot library in LEARNED (`slot_library`'s, prerequisites
    kept), in order: the i-th module renamed Ei and otherwise kept as written."""
    tail = f"\npredicate {PREDICATE}(DataFlow::Node node) {{\n  {_entry_slot()}\n}}\n"
    imports, modules = [], []
    for i, text in enumerate(learned, 1):
        if not text.endswith(tail):
            raise ValueError("LEARNED is not a learned arm's slot library (protection.slot_library, prerequisites kept)")
        entry_imports, entry = _split_imports(text[:-len(tail)])
        imports += entry_imports
        modules.append(f"module E{i} {{" + entry.removeprefix("module E1 {"))
    return imports, modules


def learned_union(learned: Sequence[str]) -> str:
    """The learned-only disjunction of the learned arms' slot libraries LEARNED: each entry in its module Ei as written,
    their imports hoisted once, and the slot predicate the OR of each entry with its prerequisites, unscoped and without
    the built-in rule (candidate A's consistency check of the set of entries)."""
    imports, modules = _modules(learned)
    imports = list(dict.fromkeys([*imports, *REQUIRED_IMPORTS]))
    slots = "\n  or\n  ".join(_entry_slot(module=f"E{i}") for i in range(1, len(modules) + 1))
    return ("\n".join(imports) + "\n\n" + "\n".join(modules)
            + f"\npredicate {PREDICATE}(DataFlow::Node node) {{\n  {slots}\n}}\n")


def extension_library(builtin: str, learned: str | Sequence[str], *, scoped: bool = True) -> str:
    """D-085's slot library from a draw's slot libraries: BUILTIN, the built-in arm's (CodeQL's protection rule), and
    LEARNED, the learned arm's (`slot_library`'s, prerequisites kept), or one such library per eligible entry, the
    offered entry's first (candidate A). Each is kept as written, the built-in body in a private module Builtin and the
    i-th entry in its module Ei, their imports hoisted once. The slot predicate is the built-in rule OR each entry with
    its prerequisites: for the method's slot (SCOPED), only the nodes the entry protects that `SCOPE` (a private
    module) keeps, so its protection is part of the unscoped union's; for the unscoped union, an ablation, every node
    each entry protects. One entry gives the one-entry library unchanged."""
    imports, builtin_body = _split_imports(builtin)
    entry_imports, entries = _modules([learned] if isinstance(learned, str) else learned)
    if len(re.findall(rf"\b{PREDICATE}\b", builtin_body)) != 1:
        raise ValueError(f"BUILTIN must define {PREDICATE} once and nothing else of that name")
    imports = list(dict.fromkeys([*imports, *entry_imports, *REQUIRED_IMPORTS]))
    if scoped:
        imports += [x for x in SCOPE_IMPORTS if x not in imports]
    what = "within the entry's scope (D-085)" if scoped else "everywhere (the unscoped union)"
    scope = " and Scope::inScope(c, v, node)" if scoped else ""
    who = "the stored entry" if len(entries) == 1 else f"each of the {len(entries)} eligible stored entries"
    slots = "\n  or\n  ".join(_entry_slot(scope=scope, module=f"E{i}") for i in range(1, len(entries) + 1))
    return ("\n".join(imports) + f"\n\nprivate module Builtin {{\n{builtin_body}}}\n\n" + "\n".join(entries) + "\n"
            + (SCOPE + "\n" if scoped else "")
            + f"/** The protection slot: CodeQL's built-in rule, or {who} with its prerequisites, {what}. */\n"
            f"predicate {PREDICATE}(DataFlow::Node node) {{\n  Builtin::{PREDICATE}(node)\n  or\n  {slots}\n}}\n")


def install(query: Path, library_text: str, out: Path) -> Path:
    """QUERY (a factored query whose pack holds the slot library) frozen under OUT with the slot's content replaced by
    LIBRARY_TEXT (refine_run.assemble)."""
    with tempfile.TemporaryDirectory() as tmp:
        lib = Path(tmp) / "ContainmentGuard.qll"
        lib.write_text(library_text)
        return assemble(query, lib, out)


_NAME = re.compile(r"^[A-Za-z_$][A-Za-z0-9_$]*$")


def operation_query(operation: dict) -> str:
    """A CodeQL query listing the calls (or constructions, member "<init>") of OPERATION's member on its type or a
    subtype, in source code, that take an argument of OPERATION's operand type or a subtype: {"type", "member",
    "operand"}, simple names. Eligibility needs one such call in the target's vulnerable version (design review
    S6-007): the operation and its operand type must meet at one actual call, not merely occur somewhere."""
    for k in ("type", "member", "operand"):
        if k != "member" or operation[k] != "<init>":
            assert _NAME.match(operation[k]), f"not a simple name: {operation[k]!r}"
    if operation["member"] == "<init>":
        callee = (f'c.(ClassInstanceExpr).getConstructedType().getASupertype*().hasName("{operation["type"]}")')
    else:
        callee = (f'c.(MethodCall).getMethod().hasName("{operation["member"]}") and '
                  f'c.(MethodCall).getMethod().getDeclaringType().getASupertype*().hasName("{operation["type"]}")')
    return ("/**\n * @name Protected operation present\n * @kind problem\n * @problem.severity recommendation\n"
            " * @id lwt/stage6/operation-present\n */\n\nimport java\n\nfrom Call c\nwhere\n"
            "  c.getEnclosingCallable().fromSource() and\n"
            f"  {callee} and\n"
            f'  c.getAnArgument().getType().(RefType).getASupertype*().hasName("{operation["operand"]}")\n'
            'select c, "protected operation"\n')


def operation_present(runner, db, operation: dict, out: Path) -> bool | None:
    """Whether the target database DB (its vulnerable version) holds one call of OPERATION with its operand type
    (`operation_query`); None if the query did not run (never evidence)."""
    import shutil
    from lwt.codeql_runner import CodeQLError
    from lwt.config import REPO_ROOT
    out.mkdir(parents=True, exist_ok=True)
    shutil.copy2(REPO_ROOT / "upstream" / "qlcoder" / "qlpack.yml", out / "qlpack.yml")
    query = out / "query.ql"
    query.write_text(operation_query(operation))
    try:
        sarif = runner.analyze(db, query).sarif_path
    except CodeQLError:
        return None
    import json
    return any(run["results"] for run in json.loads(sarif.read_text())["runs"])


def select(entries: Sequence[dict]) -> dict | None:
    """The top-ranked eligible entry: most admission pairs completed, then the larger share of the check's calls the
    target uses, then the source CVE id (a stable final tie-break). Each entry dict has `pairs_completed`,
    `call_overlap` and `source_cve`."""
    return min(entries, key=lambda e: (-e["pairs_completed"], -e["call_overlap"], e["source_cve"]), default=None)


NONE_SLOT = f"import java\nimport semmle.code.java.dataflow.DataFlow\n\npredicate {PREDICATE}(DataFlow::Node node) {{ none() }}\n"


def consistency(query: Path, library_text: str, out: Path, vulnerable: Case,
                predict: Callable[[Path, Case], tuple[bool | None, bool | None]]) -> str:
    """Historical consistency on the target's vulnerable version: "kept" if the factored QUERY with the slot `none()`
    and with LIBRARY_TEXT both report it (the benchmark's positive verdict survives the entry), "suppressed" if only
    `none()` does, "unknown" if an evaluation did not run or `none()` itself does not report it (unreachable)."""
    without, _ = predict(install(query, NONE_SLOT, out / "none"), vulnerable)
    with_entry, _ = predict(install(query, library_text, out / "entry"), vulnerable)
    if without is not True or with_entry is None:
        return "unknown"
    return "kept" if with_entry else "suppressed"
