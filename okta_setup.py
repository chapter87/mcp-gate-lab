#!/usr/bin/env python3
"""One-time bootstrap of the cloud side of mcp-gate, in an Okta tenant.

Creates (or reuses):
  * an authorization server whose audience is this MCP server's URL, with two scopes
  * a second one with a different audience ("decoy"): a token from the same tenant, for the
    same client, that was NOT issued for this server
  * two service apps, each with its own key pair and key-bound (DPoP) tokens:
      mcp-agent-reader      may be granted  mfa.pressure.read
      mcp-agent-responder   may be granted  mfa.pressure.read  mfa.token.disable
  * access policies that say exactly that, with 5-minute tokens

Needs an administrator API token once (OKTA_ADMIN_ENV names a file holding OKTA_ORG and
OKTA_TOKEN); the token is never written anywhere by this script. Private keys stay in
./keys/. Prints the non-secret settings as KEY=value lines.
"""
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

HERE = os.path.dirname(os.path.abspath(__file__))
KEYS = os.path.join(HERE, "keys")
RESOURCE = os.environ.get("RESOURCE", "http://127.0.0.1:18091/mcp")
DECOY = os.environ.get("DECOY_RESOURCE", "http://127.0.0.1:18092/mcp")
READ, DISABLE = "mfa.pressure.read", "mfa.token.disable"
APPS = {"reader": ("mcp-agent-reader", [READ]), "responder": ("mcp-agent-responder", [READ, DISABLE])}


def admin_env():
    path = os.environ.get("OKTA_ADMIN_ENV")
    if not path:
        sys.exit("set OKTA_ADMIN_ENV to a file holding OKTA_ORG=... and OKTA_TOKEN=...")
    env = {}
    with open(os.path.expanduser(path)) as f:
        for line in f:
            if "=" in line and not line.lstrip().startswith("#"):
                k, v = line.strip().split("=", 1)
                env[k] = v.strip('"')
    org = env["OKTA_ORG"].rstrip("/")
    return (org if org.startswith("http") else "https://" + org), env["OKTA_TOKEN"]


def main():
    org, token = admin_env()
    hdr = {"Authorization": "SSWS " + token, "Accept": "application/json", "Content-Type": "application/json"}

    def call(method, path, body=None, ok=(200, 201, 204)):
        req = urllib.request.Request(org + path, data=json.dumps(body).encode() if body is not None else None,
                                     headers=hdr, method=method)
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                raw, status = r.read().decode(), r.status
        except urllib.error.HTTPError as e:
            raw, status = e.read().decode(), e.code
        try:
            doc = json.loads(raw) if raw else {}
        except ValueError:
            doc = {"raw": raw[:300]}
        if status not in ok:
            sys.exit(f"{method} {path.split('?')[0]}: {status} {json.dumps(doc)[:400]}")
        return doc

    os.makedirs(KEYS, mode=0o700, exist_ok=True)
    out = {"RESOURCE": RESOURCE, "DECOY_RESOURCE": DECOY}

    # --- the two service apps, each with its own key ----------------------------------------
    clients = {}
    for short, (label, _) in APPS.items():
        pem_path = os.path.join(KEYS, short + ".pem")
        if not os.path.exists(pem_path):
            key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            fd = os.open(pem_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption()))
        key = serialization.load_pem_private_key(open(pem_path, "rb").read(), None)
        jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key()))
        jwk.update({"kid": short + "-1", "use": "sig", "alg": "RS256"})
        oauth = {"response_types": ["token"], "grant_types": ["client_credentials"], "application_type": "service",
                 "jwks": {"keys": [jwk]}, "dpop_bound_access_tokens": True}
        app = next((a for a in call("GET", "/api/v1/apps?q=" + label) if a.get("label") == label), None)
        if app is None:
            app = call("POST", "/api/v1/apps", {
                "name": "oidc_client", "label": label, "signOnMode": "OPENID_CONNECT",
                "credentials": {"oauthClient": {"token_endpoint_auth_method": "private_key_jwt"}},
                "settings": {"oauthClient": oauth}})
            print("app: created", label, file=sys.stderr)
        else:
            app["settings"]["oauthClient"].update(oauth)
            app = call("PUT", "/api/v1/apps/" + app["id"], {
                "name": app["name"], "label": label, "signOnMode": "OPENID_CONNECT",
                "credentials": app["credentials"], "settings": app["settings"]})
        clients[short] = app["credentials"]["oauthClient"]["client_id"]
        out[short.upper() + "_CLIENT_ID"] = clients[short]
        out[short.upper() + "_KID"] = short + "-1"

    # --- authorization servers ---------------------------------------------------------------
    def server(name, audience, grants):
        srv = next((s for s in call("GET", "/api/v1/authorizationServers?q=" + name) if s["name"] == name), None)
        if srv is None:
            srv = call("POST", "/api/v1/authorizationServers", {
                "name": name, "description": "lab: tokens for one MCP server", "audiences": [audience]})
            print("authorization server: created", name, file=sys.stderr)
        elif srv["audiences"] != [audience]:
            srv = call("PUT", "/api/v1/authorizationServers/" + srv["id"],
                       {"name": name, "description": srv.get("description", ""), "audiences": [audience]})
        base = "/api/v1/authorizationServers/" + srv["id"]
        have = {s["name"] for s in call("GET", base + "/scopes")}
        for sc in (READ, DISABLE):
            if sc not in have:
                call("POST", base + "/scopes", {"name": sc, "description": sc, "consent": "IMPLICIT"})
        policies = {p["name"]: p for p in call("GET", base + "/policies")}
        for short, scopes in grants.items():
            pname = "only-" + APPS[short][0]
            want = {"type": "OAUTH_AUTHORIZATION_POLICY", "name": pname, "description": "what this one client may ask for",
                    "priority": 1, "status": "ACTIVE", "conditions": {"clients": {"include": [clients[short]]}}}
            pol = policies.get(pname)
            pol = call("PUT", f"{base}/policies/{pol['id']}", dict(want, id=pol["id"])) if pol else call("POST", base + "/policies", want)
            rule = {"type": "RESOURCE_ACCESS", "name": "client-credentials", "priority": 1, "status": "ACTIVE",
                    "conditions": {"people": {"groups": {"include": ["EVERYONE"]}},
                                   "grantTypes": {"include": ["client_credentials"]}, "scopes": {"include": scopes}},
                    "actions": {"token": {"accessTokenLifetimeMinutes": 5, "refreshTokenLifetimeMinutes": 0,
                                          "refreshTokenWindowMinutes": 10080}}}
            rules = call("GET", f"{base}/policies/{pol['id']}/rules")
            if rules:
                call("PUT", f"{base}/policies/{pol['id']}/rules/{rules[0]['id']}", dict(rule, id=rules[0]["id"]))
            else:
                call("POST", f"{base}/policies/{pol['id']}/rules", rule)
        return srv["issuer"]

    out["ISSUER"] = server("mcp-gate", RESOURCE, {s: sc for s, (_, sc) in APPS.items()})
    out["DECOY_ISSUER"] = server("mcp-decoy", DECOY, {"responder": [READ, DISABLE]})
    for k, v in out.items():
        print(f"{k}={v}")


if __name__ == "__main__":
    main()
