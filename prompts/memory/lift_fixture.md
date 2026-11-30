`fix.diff` in the current directory is the fix of a security vulnerability in the Java project {repository}
({cve}). `method.java` holds the method the fix changed, as it reads after the fix and, where it existed, as it read
before. It may also hold up to three methods of the project that the changed method reaches through calls, each after
a comment that says so; they are there because they read or write files. The protected operation (step 4 below) should be one of the calls that read
or write a file in the changed method or in those methods, written with the same JDK class, method and argument
types as that call.

Write `BaseFixture.java` in the current directory: a small standalone Java program, 30 to 80 lines, that
reproduces the operation the fix protects and the check the fix added. Use only the JDK (`java.*` packages):
no other library and no code from the project. The program will be compiled and then run with neutral inputs, so
it must compile and run.

Give the program exactly this shape. The names in the patterns below (`handle`, `A`, `B`, `C`, `V`, `value`,
`other`, `operation`, `convert`) are placeholders: take every name, type and call from the method and the fix.

- One top-level class, `public class BaseFixture`, with no package declaration, no fields and no other methods.
- One method, `public static void` with the clause `throws Exception`, does all the work. Its parameters are the
  inputs the operation needs. One of them is the attacker-controlled input: write `/*@SOURCE*/` directly before
  that parameter, as in `public static void handle(A a, /*@SOURCE*/ B input, C c)`.
- Inside that method, in this order:
  1. the steps that turn the input into the value the check examines, as the method does them (with JDK types
     in place of the project's);
  2. one line that starts with `/*@DECOY*/` and declares a second local variable of the same type as that value,
     whose value does not depend on the attacker-controlled input and which the check accepts, as in
     `/*@DECOY*/ V other = <an expression that does not use the input>;`. Use it nowhere else;
  3. the check exactly as the fix wrote it (the same condition, literals included, and the same reaction, a throw
     or a return), changed only to use JDK types (a project exception becomes a JDK exception), together with the
     statements the fix added to compute what the check compares. Put it between two lines that hold only
     `/*@CHECK_BEGIN*/` and only `/*@CHECK_END*/`. Nothing declared between these two lines may be used after
     them;
  4. the protected operation: one statement on one line that starts with `/*@SINK*/`. It is a single method or
     constructor call that takes the checked value, as a variable, among its arguments and declares no variable,
     as in `/*@SINK*/ operation(value, c);` or `/*@SINK*/ operation(convert(value), c);`. The checked value
     appears once on that line, and as an argument of the call, not only as the object the call is made on.
- If the check stops the attack only because of an earlier step in the method (a normalization of the value
  before it is checked, for example), put that step between two lines that hold only `/*@PRECOND_BEGIN*/` and
  only `/*@PRECOND_END*/`, before the `/*@DECOY*/` line. If the check needs no such step, mark nothing.
- Write no comments other than these markers, and name nothing after the project.

When you are done, reply with the file name.
