#!/usr/bin/env python3
"""Test runner that keeps an isolated interpreter (-I style) while using the local dependency prefix.

The sandbox Python has no writable site-packages and ``-I`` ignores PYTHONPATH, so the editable install and the
locally prefetched wheels live under /workspace/.deps and are added through sys.path in code instead.
"""

import sys

sys.path.insert(0, "/workspace/src")
sys.path.insert(0, "/workspace/.deps/lib/python3.11/site-packages")

import pytest  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(pytest.main(sys.argv[1:]))
