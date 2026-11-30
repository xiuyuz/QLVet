# Vendored wheels

| Wheel | SHA-256 | Built from | Why |
|---|---|---|---|
| `pypika-0.48.9-py2.py3-none-any.whl` | `ba0a46dab39f1194e857964aee09b1c8cb74555a78b5ef9459356c7fdacb30b5` | PyPI sdist `PyPika-0.48.9.tar.gz`, SHA-256 `838836a61747e7c8380cd1b7ff638694b7a7335345d0f559b04b2cd832ad5378`, via `uv build --wheel` on 2026-11-11 | chromadb depends on it, but PyPI has no wheel for it. Building at install time would fetch unhashed build dependencies. With the wheel committed, `uv sync --locked --no-build` installs only hash-pinned artifacts (review S0-002). |

PyPika is licensed under Apache-2.0.
