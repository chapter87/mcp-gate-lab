#!/bin/bash
# Gate helper for the mcp-gate build: `chk.sh <check>`; run it with no argument for the list.
exec python3 "$(cd "$(dirname "$0")" && pwd)/gatechk.py" "$@"
