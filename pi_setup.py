#!/usr/bin/env python3
"""privacyIDEA side of mcp-gate: an admin account that may disable tokens and nothing else.

privacyIDEA has no admin policies by default, which means every admin may do everything.
The moment one admin policy exists, admins hold only what policies give them. So two
are written together: the existing lab administrator keeps every right (by name), and the
new "mcp-responder" account gets exactly one: disable. If the lab administrator turns out
to have lost anything, both are removed again.

    PI_URL=... PI_ADMIN=... PI_ADMIN_PASSWORD=... PI_RESPONDER=... PI_RESPONDER_PASSWORD=... python3 pi_setup.py
"""
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request

E = os.environ
BASE = E["PI_URL"].rstrip("/")
FULL, ONE = "lab-admin-keeps-all-rights", "mcp-responder-may-only-disable"


def call(method, path, data=None, token=None):
    req = urllib.request.Request(BASE + path, method=method, data=urllib.parse.urlencode(data).encode() if data else None,
                                 headers={"Authorization": token} if token else {})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read())
        except ValueError:
            return e.code, {}


def login(user, pw):
    status, doc = call("POST", "/auth", {"username": user, "password": pw})
    return doc["result"]["value"]["token"] if status == 200 else None


def main():
    adm = login(E["PI_ADMIN"], E["PI_ADMIN_PASSWORD"])
    if not adm:
        sys.exit("cannot log in as the lab administrator")
    defs = call("GET", "/policy/defs/admin", token=adm)[1]["result"]["value"]
    rights = sorted(k for k, v in defs.items() if v.get("type") == "bool")
    have = {p["name"]: p for p in call("GET", "/policy/", token=adm)[1]["result"]["value"]}
    others = [n for n, p in have.items() if p["scope"] == "admin" and n not in (FULL, ONE)]
    if others:
        sys.exit(f"other admin policies exist ({others}); not touching admin rights")
    # the full-rights policy first: there must be no moment in which the lab administrator holds less
    for name, who, actions in ((FULL, E["PI_ADMIN"], rights), (ONE, E["PI_RESPONDER"], ["disable"])):
        status, doc = call("POST", "/policy/" + name, {
            "scope": "admin", "action": ",".join(actions), "adminuser": who, "adminrealm": "", "realm": "",
            "active": "true", "priority": "1"}, adm)
        if status != 200:
            sys.exit(f"could not write policy {name}: {status} {json.dumps(doc)[:200]}")
    # prove the lab administrator lost nothing that the lab uses; undo if it did
    probes = [("GET", "/token/?pagesize=1"), ("GET", "/policy/"), ("GET", "/realm/"), ("GET", "/system/"), ("GET", "/audit/?pagesize=1"),
              ("GET", "/resolver/"), ("GET", "/event/")]
    adm = login(E["PI_ADMIN"], E["PI_ADMIN_PASSWORD"])
    lost = [p for m, p in probes if call(m, p, token=adm)[0] != 200]
    if lost:
        for name in (ONE, FULL):
            call("DELETE", "/policy/" + name, token=adm)
        sys.exit(f"the lab administrator lost access to {lost}; both policies removed again")
    print(f"PI_ADMIN_POLICIES_OK lab_admin_rights={len(rights)} responder_rights=1")


if __name__ == "__main__":
    main()
