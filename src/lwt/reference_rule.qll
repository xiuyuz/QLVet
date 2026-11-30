/**
 * The hand-written reference protection rule (D-064): a positive control for the protection slot, not a ceiling.
 *
 * Installed as a query's `ContainmentGuard.qll` (`lwt.reference_rule`). A node is protected
 * (`isContainmentGuarded`) iff it is a use of a path that a containment check accepted (`guards`):
 * - the check canonicalizes or normalizes the path (`getCanonicalPath`, `getCanonicalFile`, `toRealPath`,
 *   `Path.normalize`; possibly in an earlier statement) and compares the result, from index 0, with a prefix by a
 *   one-argument `startsWith` (String or Path). The prefix is not a bare separator or the empty string. When the
 *   checked path is visibly built under a directory (`new File(d, x)`, `d.resolve(x)`, `Paths.get(d, x)`, `d + x`),
 *   the prefix must be that directory (`d`, possibly canonicalized, normalized or with a separator appended); when the
 *   rule cannot see a directory, it assumes the prefix is the destination (an explicit condition of the rule). The
 *   strict variant (`refStrict`) also requires a separator-terminated prefix or `Path.startsWith`;
 * - the use is the same path as the checked value: one SSA value, or an expression built the same way from the same
 *   values. At the top level, changes of representation (String, File, Path), absolutization and canonicalization
 *   keep the path; inside a concatenation or a call's arguments only variables and casts are looked through, since
 *   converting a component changes the assembled path. Two calls are the same value only if they call the same stable
 *   method (a getter that returns a field, a File constructor, or a pure path or string builder of the JDK) with the
 *   same number of equal arguments on equal receivers; two field reads only if they read one SSA definition or one
 *   static final constant;
 * - the check's failing outcome prevents the use, and the check runs first: the use lies where the check passed (an
 *   inline `if`, or a call to a boolean helper that returns such a check of its incoming parameter), or after the
 *   normal return of a call to a helper that returns normally only when its check of its incoming parameter passed.
 *   A use reached when the helper threw (a handler, `finally`, or the code after an empty handler) is not protected.
 * Not protected: a check of another value, an ignored result, a check after the use, `getAbsolutePath` without
 * canonicalization. Protection is per use: a use of the same value that the check does not cover stays visible.
 *
 * The check's own reads of the checked path inside the condition of an effective check (one whose failure leaves the
 * code, e.g. `new File(p)` in `if (!new File(p).getCanonicalPath().startsWith(d)) throw ...`) are part of the check,
 * not uses. Only reads of the whole checked path count, so the parts it was built from stay visible.
 *
 * CodeQL's `PathInjectionSanitizer` is deliberately not used: the built-in rule is a separate arm.
 *
 * Known limitations of this positive control (review round 2; none of them occurs in the development subjects,
 * checked on 22 Nov 2026 over every variant's checks, helpers and handlers):
 * - casts inside a rebuilt path are looked through, including ones that change the value: a name built with
 *   `(char) code + tail` and one built with `code + tail` count as one path (REF-002);
 * - a getter is trusted to return one value on one receiver: a direct write to its field between the two calls, or a
 *   getter whose single return reads a different record on each call, is not noticed (REF-002);
 * - a helper's check is credited without its directory argument: a call that passes another directory than the one
 *   the candidate is visibly built under still protects (REF-003);
 * - reads of the checked path inside an effective check are barriers even when the rejecting path reaches a use, as
 *   in a handler that catches the exception thrown on rejection, or after a `break` taken on rejection (REF-006);
 * - a helper is summarized from the declaration the call names: an overriding method that does not check is credited
 *   with the base method's validation (REF-007).
 */

import java
import semmle.code.java.dataflow.DataFlow
private import semmle.code.java.dataflow.SSA
private import semmle.code.java.controlflow.Guards

/** Holds for the strict variant (label_strict); `lwt.reference_rule` switches it. */
private predicate refStrict() { none() }

private predicate refPathType(Type t) {
  t instanceof TypeString or t instanceof TypeFile or t instanceof TypePath
}

/** `e` denotes the same path as `inner`: a cast, a change of representation, or an absolutization. */
private predicate refConversion(Expr e, Expr inner) {
  inner = e.(CastExpr).getExpr()
  or
  exists(ClassInstanceExpr c | c = e |
    c.getConstructedType() instanceof TypeFile and
    c.getNumArgument() = 1 and
    inner = c.getArgument(0)
  )
  or
  exists(MethodCall m | m = e |
    m.getMethod().getDeclaringType() instanceof TypeFile and
    m.getMethod().hasName(["toPath", "getPath", "toString", "getAbsolutePath", "getAbsoluteFile"]) and
    inner = m.getQualifier()
    or
    m.getMethod().getDeclaringType() instanceof TypePath and
    m.getMethod().hasName(["toFile", "toString", "toAbsolutePath"]) and
    inner = m.getQualifier()
    or
    m.getMethod().getDeclaringType().hasQualifiedName("java.nio.file", ["Paths", "Path"]) and
    m.getMethod().hasName(["get", "of"]) and
    m.getNumArgument() = 1 and
    inner = m.getArgument(0)
  )
}

/** `e` is the canonical or normalized form of the path `inner`. */
private predicate refCanonicalization(MethodCall e, Expr inner) {
  (
    e.getMethod().getDeclaringType() instanceof TypeFile and
    e.getMethod().hasName(["getCanonicalPath", "getCanonicalFile"])
    or
    e.getMethod().getDeclaringType() instanceof TypePath and
    e.getMethod().hasName(["toRealPath", "normalize"])
  ) and
  inner = e.getQualifier()
}

/** `e` reads a path variable (a local, or a field SSA tracks) whose reaching definition assigns `inner`. */
private predicate refLocal(VarAccess e, Expr inner) {
  refPathType(e.getType()) and
  exists(SsaExplicitUpdate d |
    e = d.getAUse() and inner = d.getDefiningExpr().(VariableAssign).getSource()
  )
}

/** A step that keeps a value exactly: a cast, or a variable read to its reaching assignment. */
private predicate refExactStep(Expr e, Expr inner) { inner = e.(CastExpr).getExpr() or refLocal(e, inner) }

/** A step towards the expression that gives a path its value, keeping canonicalization. */
private predicate refValueStep(Expr e, Expr inner) { refConversion(e, inner) or refLocal(e, inner) }

/** A step towards the expression that gives a path its value. */
private predicate refPathStep(Expr e, Expr inner) {
  refValueStep(e, inner) or refCanonicalization(e, inner)
}

/** The expression that gives `e`'s path its value: `e` without conversions, canonicalization and variables. */
bindingset[e]
private Expr refRoot(Expr e) { refPathStep*(e, result) and not refPathStep(result, _) }

/** The expression that gives `e` its exact value: `e` without casts and variables. */
bindingset[e]
private Expr refExactRoot(Expr e) { refExactStep*(e, result) and not refExactStep(result, _) }

// ---- checks ------------------------------------------------------------------------------------------------------

/** A separator: `File.separator`, `"/"`, `'/'`, `System.getProperty("file.separator")`, or a constant holding one. */
private predicate refSeparator(Expr e) {
  e.(FieldAccess).getField().hasQualifiedName("java.io", "File", ["separator", "separatorChar"])
  or
  e.(CompileTimeConstantExpr).getStringValue() = ["/", "\\"]
  or
  e.(CharacterLiteral).getValue() = ["/", "\\"]
  or
  e.(MethodCall).getMethod().hasQualifiedName("java.lang", "System", "getProperty") and
  e.(MethodCall).getArgument(0).(CompileTimeConstantExpr).getStringValue() = "file.separator"
  or
  exists(Field f | e = f.getAnAccess() and f.isFinal() and refSeparator(f.getInitializer()))
}

/** `e` is a prefix that ends with a separator. */
private predicate refSeparatorTerminated(Expr e) {
  refSeparator(e.(AddExpr).getRightOperand())
  or
  e.(CompileTimeConstantExpr).getStringValue().regexpMatch(".*[/\\\\]")
  or
  exists(Expr inner | refValueStep(e, inner) and refSeparatorTerminated(inner))
}

/** `sw` cannot accept a sibling such as `<dest>-evil`: a `Path.startsWith`, or a separator-terminated prefix. */
private predicate refStrictPrefix(MethodCall sw) {
  sw.getMethod().getDeclaringType() instanceof TypePath
  or
  refSeparatorTerminated(sw.getArgument(0))
}

/** The directory a prefix names: the prefix through conversions and variables, without a trailing separator. */
bindingset[prefix]
private Expr refPrefixBase(Expr prefix) {
  exists(Expr p | refValueStep*(prefix, p) and not refValueStep(p, _) |
    if refSeparator(p.(AddExpr).getRightOperand()) then result = p.(AddExpr).getLeftOperand() else result = p
  )
}

/** The directory the path `root` is visibly built under: `new File(d, x)`, `d.resolve(x)`, `Paths.get(d, x)`, `d + x`. */
private predicate refDestination(Expr root, Expr d) {
  exists(ClassInstanceExpr c | c = root |
    c.getConstructedType() instanceof TypeFile and c.getNumArgument() = 2 and d = c.getArgument(0)
  )
  or
  exists(MethodCall m | m = root |
    m.getMethod().getDeclaringType() instanceof TypePath and
    m.getMethod().hasName("resolve") and
    d = m.getQualifier()
    or
    m.getMethod().getDeclaringType().hasQualifiedName("java.nio.file", ["Paths", "Path"]) and
    m.getMethod().hasName(["get", "of"]) and
    m.getNumArgument() >= 2 and
    d = m.getArgument(0)
  )
  or
  d = refPrefixBase(root.(AddExpr).getLeftOperand())
}

/** `d` and `p` denote the same directory: the same root, one SSA value, or one static final constant. */
bindingset[d, p]
private predicate refSameDirectory(Expr d, Expr p) {
  exists(Expr rd, Expr rp | rd = refRoot(d) and rp = refRoot(p) |
    rd = rp
    or
    exists(SsaVariable v | rd = v.getAUse() and rp = v.getAUse())
    or
    exists(Field f | f.isStatic() and f.isFinal() and rd = f.getAnAccess() and rp = f.getAnAccess())
  )
}

/** `prefix` can stand for the destination of `checked`: it names a directory, the one `checked` is built under. */
bindingset[checked, prefix]
private predicate refDestinationPrefix(Expr checked, Expr prefix) {
  exists(Expr base | base = refPrefixBase(prefix) |
    not refSeparator(base) and
    not base.(CompileTimeConstantExpr).getStringValue() = "" and
    (
      not refDestination(refRoot(checked), _)
      or
      exists(Expr d | refDestination(refRoot(checked), d) and refSameDirectory(d, base))
    )
  )
}

/**
 * `check` is a containment check of `checked`; true means contained. Either `x.startsWith(prefix)` (String or Path,
 * from index 0) where `x` is a canonical or normalized form of `checked` (through conversions and variables) and
 * `prefix` stands for its destination, or a call to a boolean method that returns such a check of one of its incoming
 * parameters.
 */
private predicate refContainmentCheck(Expr check, Expr checked) {
  exists(MethodCall sw, MethodCall canon |
    sw = check and
    sw.getMethod().hasName("startsWith") and
    sw.getNumArgument() = 1 and
    (
      sw.getMethod().getDeclaringType() instanceof TypeString or
      sw.getMethod().getDeclaringType() instanceof TypePath
    ) and
    refValueStep*(sw.getQualifier(), canon) and
    refCanonicalization(canon, checked) and
    refDestinationPrefix(checked, sw.getArgument(0)) and
    (refStrict() implies refStrictPrefix(sw))
  )
  or
  exists(MethodCall call, int i |
    call = check and
    refCheckingMethod(call.getMethod().getSourceDeclaration(), i) and
    checked = call.getArgument(i)
  )
}

/** `e` is the value parameter `i` of `m` has on entry. */
private predicate refIncoming(Method m, int i, Expr e) {
  exists(SsaImplicitInit init | init.isParameterDefinition(m.getParameter(i)) and e = init.getAUse())
}

/** `m` returns, in its only return statement, a containment check of its `i`th parameter's incoming value. */
private predicate refCheckingMethod(Method m, int i) {
  m.getReturnType() instanceof BooleanType and
  strictcount(ReturnStmt r | r.getEnclosingCallable() = m) = 1 and
  exists(ReturnStmt r, Expr checked |
    r.getEnclosingCallable() = m and
    refContainmentCheck(r.getResult(), checked) and
    refIncoming(m, i, refRoot(checked))
  )
}

/** `m` returns normally only if a containment check of its `i`th parameter's incoming value passed. */
private predicate refValidatingMethod(Method m, int i) {
  exists(Expr check, Expr checked, ControlFlow::NormalExitNode exit |
    refContainmentCheck(check, checked) and
    check.getEnclosingCallable() = m and
    refIncoming(m, i, refRoot(checked)) and
    exit.getEnclosingCallable() = m and
    check.(Guard).controls(exit.getBasicBlock(), true)
  )
}

/** The check's failure leaves the code: `if (!check) <exit>`, or `if (check) ... else <exit>`. */
private predicate refEffective(Expr check) {
  exists(IfStmt s |
    s.getCondition().(LogNotExpr).getExpr() = check and refExits(s.getThen())
    or
    s.getCondition() = check and refExits(s.getElse())
  )
}

private predicate refExits(Stmt s) {
  s instanceof ThrowStmt or
  s instanceof ReturnStmt or
  s instanceof ContinueStmt or
  s instanceof BreakStmt or
  refExits(s.(BlockStmt).getLastStmt())
}

/**
 * `use` is evaluated only after `call` returned normally: the call's normal successor, reached from the call alone
 * and never by its exception, dominates the use. A use reached when the call threw (a handler, `finally`, after an
 * empty handler) is excluded.
 */
private predicate refAfter(Expr call, Expr use) {
  exists(ControlFlowNode n, BasicBlock b1, int i, BasicBlock b2, int j |
    n = call.getControlFlowNode().getANormalSuccessor() and
    not n = call.getControlFlowNode().getAnExceptionSuccessor() and
    strictcount(n.getAPredecessor()) = 1 and
    b1.getNode(i) = n and
    b2.getNode(j) = use.getControlFlowNode()
  |
    b1.strictlyDominates(b2) or b1 = b2 and i <= j
  )
}

/**
 * `use`, a path expression, lies where `check` of `checked` has passed: in a block the check controls with its
 * passing outcome, or after the normal return of a call to a validating method.
 */
private predicate refRegion(Expr check, Expr checked, Expr use) {
  refPathType(use.getType()) and
  (
    refContainmentCheck(check, checked) and
    check.(Guard).controls(use.getBasicBlock(), true)
    or
    exists(MethodCall call, int i |
      call = check and
      refValidatingMethod(call.getMethod().getSourceDeclaration(), i) and
      checked = call.getArgument(i) and
      use.getEnclosingCallable() = call.getEnclosingCallable() and
      refAfter(call, use)
    )
  )
}

/** `e`, a path expression, is inside the condition of an effective check of `checked`. */
private predicate refInCheck(Expr check, Expr checked, Expr e) {
  refContainmentCheck(check, checked) and
  refEffective(check) and
  e.getParent+() = check and
  refPathType(e.getType())
}

// ---- same path ---------------------------------------------------------------------------------------------------

private predicate refPart(Expr p, int i, Expr c) {
  c = p.(AddExpr).getLeftOperand() and i = 0
  or
  c = p.(AddExpr).getRightOperand() and i = 1
  or
  c = p.(MethodCall).getQualifier() and i = -1
  or
  c = p.(Call).getArgument(i)
}

/** Two calls of `m` with equal arguments give equal values: a getter, a File constructor, a pure JDK path builder. */
private predicate refStable(Callable m) {
  m instanceof Method and
  m.getNumberOfParameters() = 0 and
  m.getBody().getNumStmt() = 1 and
  exists(ReturnStmt r | r.getEnclosingCallable() = m and r.getResult() instanceof FieldRead)
  or
  m.(Constructor).getDeclaringType() instanceof TypeFile
  or
  m.(Method).hasQualifiedName("java.nio.file", "Path", ["resolve", "of"])
  or
  m.(Method).hasQualifiedName("java.nio.file", "Paths", "get")
  or
  m.(Method).hasQualifiedName("java.lang", "String", "concat")
}

bindingset[a, b]
private predicate refSameShape(Expr a, Expr b) {
  a instanceof AddExpr and b instanceof AddExpr
  or
  exists(Call ca, Call cb | ca = a and cb = b |
    ca.getCallee().getSourceDeclaration() = cb.getCallee().getSourceDeclaration() and
    refStable(ca.getCallee().getSourceDeclaration()) and
    ca.getNumArgument() = cb.getNumArgument()
  )
}

/** Roots whose equality is asked: a checked path with a candidate use (path roots), and their parts (exact roots). */
private predicate refCompared(Expr a, Expr b) {
  exists(Expr checked, Expr e | refRegion(_, checked, e) or refInCheck(_, checked, e) |
    a = refRoot(checked) and b = refRoot(e)
  )
  or
  exists(Expr pa, Expr pb, int i, Expr ca, Expr cb |
    refCompared(pa, pb) and
    refSameShape(pa, pb) and
    refPart(pa, i, ca) and
    refPart(pb, i, cb) and
    a = refExactRoot(ca) and
    b = refExactRoot(cb)
  )
}

/** Two roots denote the same value. */
private predicate refEqualRoot(Expr a, Expr b) {
  refCompared(a, b) and
  (
    a = b
    or
    exists(SsaVariable v | a = v.getAUse() and b = v.getAUse())
    or
    a.(CompileTimeConstantExpr).getStringValue() = b.(CompileTimeConstantExpr).getStringValue()
    or
    exists(Field f | f.isStatic() and f.isFinal() and a = f.getAnAccess() and b = f.getAnAccess())
    or
    a instanceof ThisAccess and b instanceof ThisAccess
    or
    refSameShape(a, b) and refPartsEqual(a, b)
  )
}

private predicate refPartEqual(Expr a, Expr b, int i) {
  exists(Expr ca, Expr cb |
    refCompared(a, b) and
    refPart(a, i, ca) and
    refPart(b, i, cb) and
    refEqualRoot(refExactRoot(ca), refExactRoot(cb))
  )
}

private predicate refPartsEqual(Expr a, Expr b) {
  refCompared(a, b) and
  (
    a instanceof AddExpr and refPartEqual(a, b, 0) and refPartEqual(a, b, 1)
    or
    a instanceof Call and
    (
      not exists(a.(MethodCall).getQualifier()) and not exists(b.(MethodCall).getQualifier())
      or
      refPartEqual(a, b, -1)
    ) and
    (a.(Call).getNumArgument() = 0 or refPartEqual(a, b, 0)) and
    (a.(Call).getNumArgument() <= 1 or refPartEqual(a, b, 1)) and
    (a.(Call).getNumArgument() <= 2 or refPartEqual(a, b, 2)) and
    a.(Call).getNumArgument() <= 3
  )
}

/** `a` and `b` denote the same path. */
private predicate refSamePath(Expr a, Expr b) { refEqualRoot(refRoot(a), refRoot(b)) }

// ---- the rule ----------------------------------------------------------------------------------------------------

/** `use` is protected by `check`, which validated `checked`, the same path as the use. */
predicate guards(Expr check, Expr checked, DataFlow::Node use) {
  refRegion(check, checked, use.asExpr()) and refSamePath(checked, use.asExpr())
}

/** `node` reads the checked path inside the condition of an effective `check`: part of the check, not a use. */
predicate checkReads(Expr check, DataFlow::Node node) {
  exists(Expr checked |
    refInCheck(check, checked, node.asExpr()) and refSamePath(checked, node.asExpr())
  )
}

/** The protection slot. */
predicate isContainmentGuarded(DataFlow::Node node) { guards(_, _, node) or checkReads(_, node) }
