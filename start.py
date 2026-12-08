#!/usr/bin/env python3
"""Entry point. `python start.py --dry-run` works without any config."""

import json
import sys

from stealer.main import cli

if __name__ == "__main__":
    result = cli()
    print(json.dumps(result, indent=2, ensure_ascii=False))
    sys.exit(0 if result.get("status") in ("ok", "vm", "busy") else 1)
