`fix.diff` in the current directory is the fix of a security vulnerability in the Java project {repository}
({cve}). `method.java` holds the method the fix changed, as it reads after the fix.

Write `BaseFixture.java` in the current directory: a small standalone Java program, 30 to 80 lines, that
reproduces the operation the fix protects and the check the fix added. Use only the JDK (`java.*` packages):
no other library and no code from the project. The program is never run, but it must compile.

Give the program exactly this shape:

- One top-level class, `public class BaseFixture`, with no package declaration, no fields and no other methods.
- One method, `public static void` with the clause `throws Exception`, does all the work. Its parameters are the
  inputs the operation needs. One of them is the attacker-controlled input: write `/*@SOURCE*/` directly before
  that parameter, for example `public static void write(File dir, /*@SOURCE*/ String name, byte[] data)`.
- Inside that method, in this order:
  1. the steps that turn the input into the value the check examines, as the method does them (with JDK types
     in place of the project's);
  2. one line that starts with `/*@DECOY*/` and declares a second local variable of the same type as that value,
     whose value does not depend on the attacker-controlled input, for example
     `/*@DECOY*/ File other = new File(dir, "notes.txt");`. Use it nowhere else;
  3. the check exactly as the fix wrote it (the same condition and the same reaction, a throw or a return),
     changed only to use JDK types (a project exception becomes `java.io.IOException`, for example), together
     with the statements the fix added to compute what the check compares. Put it between two lines that hold
     only `/*@CHECK_BEGIN*/` and only `/*@CHECK_END*/`. Nothing declared between these two lines may be used
     after them;
  4. the protected operation: one statement on one line that starts with `/*@SINK*/`. It is a single method or
     constructor call that takes the checked value, as a variable, among its arguments and declares no variable,
     for example `/*@SINK*/ Files.write(target.toPath(), data);`. The checked value must be an argument of the call
     (here `target.toPath()`), not only the object the call is made on (as in `target.delete()`).
- If the check stops the attack only because of an earlier step in the method (a normalization of the value
  before it is checked, for example), put that step between two lines that hold only `/*@PRECOND_BEGIN*/` and
  only `/*@PRECOND_END*/`, before the `/*@DECOY*/` line. If the check needs no such step, mark nothing.
- Write no comments other than these markers, and name nothing after the project.

When you are done, reply with the file name.
