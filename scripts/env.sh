# Activate the QLVet project environment.
#
#   source scripts/env.sh
#
# Puts the project's pinned tools first on PATH and keeps all large state
# under LWT_DATA_ROOT (default $HOME/qlvet-data). Override
# LWT_DATA_ROOT before sourcing to reproduce elsewhere.

export LWT_DATA_ROOT="${LWT_DATA_ROOT:-$HOME/qlvet-data}"
export LWT_REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]:-${(%):-%x}}")/.." && pwd)"

# Do not inherit another project's Python environment. A stale CONDA_PREFIX
# makes `uv pip` and `uv python find` target that environment instead of ours.
unset CONDA_PREFIX CONDA_DEFAULT_ENV CONDA_PROMPT_MODIFIER CONDA_SHLVL PYTHONPATH PYTHONHOME
# Our package is not installed; import it from this checkout's src/.
export PYTHONPATH="$LWT_REPO_ROOT/src"

# Every tool writes only under the data root (review S0-004): uv's Python
# executables, caches of uv/pip/npm.
export UV_CACHE_DIR="$LWT_DATA_ROOT/cache/uv"
export UV_PYTHON_INSTALL_DIR="$LWT_DATA_ROOT/tools/python"
export UV_PYTHON_BIN_DIR="$LWT_DATA_ROOT/tools/bin"
export UV_PYTHON_PREFERENCE=only-managed
export UV_PROJECT_ENVIRONMENT="$LWT_DATA_ROOT/venv"
export VIRTUAL_ENV="$UV_PROJECT_ENVIRONMENT"
export PIP_CACHE_DIR="$LWT_DATA_ROOT/cache/pip"
export npm_config_cache="$LWT_DATA_ROOT/cache/npm"

export CODEQL_VERSION=2.22.2
export CODEQL_HOME="$LWT_DATA_ROOT/tools/codeql-$CODEQL_VERSION/codeql"
export CODEQL_DIST="$CODEQL_HOME"

export PATH="$UV_PROJECT_ENVIRONMENT/bin:$LWT_DATA_ROOT/tools/bin:$CODEQL_HOME:$PATH"
