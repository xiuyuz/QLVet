- Defines `{interface}`, a barrier: the data-flow nodes
  it holds for are treated as protected, e.g. `predicate isBarrier(DataFlow::Node node) {{ {predicate}(node) }}`.
- Applicability: checked automatically on this project's code; it recognizes a protection that
  this project's change adds.
- Admitted because: {admission}{tested}
- Untested: {untested}

```ql
{code}
```
