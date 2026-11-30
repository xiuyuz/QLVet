"""Paths and configuration loading."""

from __future__ import annotations

import csv
import hashlib
import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_DATA_ROOT = Path.home() / "qlvet-data"
UPSTREAM_DATA = REPO_ROOT / "upstream" / "qlcoder" / "data"
# Where compile-only dependency jars and their checksums come from (scripts/prepare_challenges.py fetch_jars): Maven
# Central, or a mirror with its layout named by $LWT_MAVEN_CENTRAL (D-075: Central answered HTTP 429 on 23 Nov).
MAVEN_CENTRAL, MAVEN_CENTRAL_ENV = "https://repo1.maven.org/maven2", "LWT_MAVEN_CENTRAL"


def maven_central(default: str = MAVEN_CENTRAL) -> str:
    """The Maven Central base in use: $LWT_MAVEN_CENTRAL when set, else DEFAULT; without a trailing slash."""
    return (os.environ.get(MAVEN_CENTRAL_ENV) or default).rstrip("/")
# CVEs outside upstream's benchmark, recorded in upstream's own columns (D-075): extra course targets only.
EXTRA_DATA = REPO_ROOT / "configs" / "extra_targets"


def benchmark_rows(name: str) -> tuple[list[str], list[dict[str, str]]]:
    """The header and rows of upstream's data/NAME (project_info.csv, fix_info.csv), then those of the extra targets'
    file of that name, which has upstream's header and no CVE that upstream has (D-075)."""
    with (UPSTREAM_DATA / name).open(newline="") as f:
        reader = csv.DictReader(f)
        header, rows = list(reader.fieldnames or ()), list(reader)
    extra = EXTRA_DATA / name
    if extra.exists():
        with extra.open(newline="") as f:
            reader = csv.DictReader(f)
            more = list(reader)
        if list(reader.fieldnames or ()) != header:
            raise ValueError(f"{extra}: not upstream's header")
        if clash := sorted({r["cve_id"] for r in more} & {r["cve_id"] for r in rows}):
            raise ValueError(f"{extra}: {clash} are upstream's")
        rows += more
    return header, rows


@dataclass(frozen=True)
class LwtPaths:
    repo: Path
    data: Path

    @classmethod
    def from_env(cls) -> LwtPaths:
        return cls(repo=REPO_ROOT, data=Path(os.environ.get("LWT_DATA_ROOT", DEFAULT_DATA_ROOT)))

    @property
    def tools(self) -> Path:
        return self.data / "tools"

    @property
    def runs(self) -> Path:
        return self.data / "runs"

    @property
    def secrets(self) -> Path:
        return self.data / "secrets"

    @property
    def cache(self) -> Path:
        return self.data / "cache"

    @property
    def ledger(self) -> Path:
        return self.data / "ledger" / "usage.sqlite3"

    @property
    def private_evaluation(self) -> Path:
        return self.repo / "private_evaluation"



def load_project_config(path: Path | None = None) -> dict[str, Any]:
    with open(path or REPO_ROOT / "configs" / "project.yaml") as f:
        return yaml.safe_load(f)


def load_harness_lock(path: Path | None = None) -> dict[str, Any]:
    with open(path or REPO_ROOT / "configs" / "harness.lock.json") as f:
        return json.load(f)


def canonical_hash(obj: Any) -> str:
    """SHA-256 of canonical JSON; used for config, prompt and cache-key hashes."""
    data = json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str).encode()
    return hashlib.sha256(data).hexdigest()
