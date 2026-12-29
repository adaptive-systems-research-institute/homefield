#!/usr/bin/env python3
"""Stand in for nft in unit tests. State is kept beside this file.

scripts/test-defender.sh runs the same path against the real firewall.
"""
import json
import pathlib
import re
import sys

here = pathlib.Path(__file__).resolve().parent
state = here / "elements.json"
elements = json.loads(state.read_text()) if state.exists() else {}
args = sys.argv[1:]
if args == ["-f", "-"]:
    script = sys.stdin.read()
    for verb, name, address, comment in re.findall(
        r'^(add|delete) element inet homefield (\w+) \{ (\S+) (?:comment "([^"]+)" )?\}$',
        script,
        re.M,
    ):
        entries = elements.setdefault(name, {})
        if verb == "add":
            entries[address] = comment
        else:
            del entries[address]
    state.write_text(json.dumps(elements))
    # Stop after the change, as if Homefield had died before recording it.
    fail = here / "fail-after-change"
    if "add element" in script and fail.exists():
        fail.unlink()
        sys.exit("stopped after the change")
elif args[:4] == ["-j", "list", "set", "inet"]:
    found = [
        {"elem": {"val": address, "comment": comment}}
        for address, comment in elements.get(args[5], {}).items()
    ]
    print(json.dumps({"nftables": [{"set": {"elem": found}}]}))
elif args[:4] == ["-j", "list", "chain", "inet"]:
    rules = [
        {"rule": {"expr": [{"match": {"right": f"@{name}"}}, {"drop": None}]}}
        for name in ("blocked4", "blocked6")
    ]
    print(json.dumps({"nftables": rules}))
else:
    sys.exit(f"unexpected arguments: {args}")
