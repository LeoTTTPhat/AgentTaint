"""Dependency-free test runner (use `pytest` if available, else `python run_tests.py`).

Discovers every ``test_*`` function in ``tests/`` and runs it, reporting
pass/fail. Tests use plain ``assert`` and take no fixtures, so they run
identically under pytest.
"""
from __future__ import annotations

import importlib.util
import os
import sys
import traceback

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)
TESTS = os.path.join(ROOT, "tests")


def _load(path):
    name = "t_" + os.path.splitext(os.path.basename(path))[0]
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def main() -> int:
    files = sorted(f for f in os.listdir(TESTS) if f.startswith("test_") and f.endswith(".py"))
    passed = failed = 0
    failures = []
    for f in files:
        mod = _load(os.path.join(TESTS, f))
        for attr in sorted(dir(mod)):
            if not attr.startswith("test_"):
                continue
            fn = getattr(mod, attr)
            if not callable(fn):
                continue
            try:
                fn()
                passed += 1
                print(f"  PASS {f}::{attr}")
            except Exception as exc:  # noqa: BLE001
                failed += 1
                failures.append((f, attr, traceback.format_exc()))
                print(f"  FAIL {f}::{attr}  -> {exc}")
    print(f"\n{passed} passed, {failed} failed")
    for f, attr, tb in failures:
        print(f"\n=== {f}::{attr} ===\n{tb}")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
