## This session
Your tools are Read, Glob, Grep and Write, confined to your working directory; there is no shell. So the Maven
cache and `javap` above are not available: the manifest's `source` paths point at copies of the challenge trees
inside your working directory. Where a verdict depends on a library call (the JDK included), judge it from the
library's documented behaviour and say so in the justification.

Write your answer to `answer.json` in your working directory: one JSON object that validates against this JSON
schema. That file is the only output that is read.

