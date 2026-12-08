#!/usr/bin/env python3
"""Checks for mcp-gate. `chk.sh <check>`; each prints one line ending in _OK (or a measured line) or _FAIL.

  health          the server answers, refuses an empty request, and says which identity provider it trusts
  tests           offline decision tests pass, and every bug planted in the gate is caught by them
  sdk-alone       what the MCP SDK's bearer auth accepts by itself, measured (the reason for the extra layer)
  idp-policy      the identity provider gives each agent only its scopes, 5-minute key-bound tokens
  sdk-client      the SDK's own client gets through with a key-bound token
  wz-chain        pressure on a person (previous build's alert) -> reader agent looks -> responder agent disables
  wz-no-token     no token                                        -> 401, rule 100783
  wz-scope        reader agent reaches for the write tool         -> refused, token untouched, rule 100784
  wz-stolen       a valid token without its key, three ways       -> 401, rule 100785
  wz-replay       a captured proof reused, three ways             -> 401, rule 100786
  wz-other        a valid token the same tenant issued for another resource -> 401, rule 100787
  wz-forged       self-signed, unsigned and tampered tokens       -> 401, rule 100788
  wz-expired      a token one second past its five minutes        -> 401, rule 100788
  wz-probe        a run of refusals from one address              -> rule 100789
  isolation       what the server's container and its two downstream credentials can and cannot do
  no-secrets      no token or proof used in this run is in the SIEM or the server's log
  restart         a proof captured before a restart is refused after it; service comes back by itself
  fireup          wired into the lab's start/status/verify script
  regress         the earlier builds still pass their own health checks; nothing left behind
"""
import hashlib
import json
import os
import re
import secrets
import signal
import subprocess
import sys
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(1, os.path.join(os.path.dirname(HERE), "push-fatigue"))
import jwt                                                  # noqa: E402
import agent                                                # noqa: E402
import labchk as pf                                         # noqa: E402  (the previous build's lab driver: phones, SIEM access)

Fail, run, need, data, wait_alert, alerts = pf.Fail, pf.run, pf.need, pf.data, pf.wait_alert, pf.alerts


def envfile(path):
    out = {}
    with open(path) as f:
        for line in f:
            if "=" in line and not line.startswith("#"):
                k, v = line.rstrip("\n").split("=", 1)
                out[k] = v
    return out


O = envfile(os.path.join(HERE, ".okta.env"))
E = envfile(os.path.join(HERE, ".env"))
URL = O["RESOURCE"]
READ, DISABLE = "mfa.pressure.read", "mfa.token.disable"
IMG, CTR, UNIT = "localhost/iamlab-mcp-gate:2.3.0", "iamlab-mcp-gate", "iam-mcp-gate"


def who(short):
    return agent.Agent(O["ISSUER"], O[short.upper() + "_CLIENT_ID"], open(os.path.join(HERE, "keys", short + ".pem"), "rb").read(),
                       O[short.upper() + "_KID"])


def tag():
    return "mg" + secrets.token_hex(5)


def raw(tool, args, authorization=None, proof=None, rid=None):
    return agent.send(URL, agent.rpc_tool(tool, args), authorization=authorization, proof=proof, rid=rid)


def refused(reply, why):
    status, body, hdrs = reply
    if status != 401 or (body or {}).get("error_description") != why or "DPoP" not in (hdrs.get("WWW-Authenticate") or ""):
        raise Fail(f"expected 401 {why}, got {status} {json.dumps(body)[:120]}")


def rule_for(rid, rule, timeout=80):
    a = need(wait_alert(rid, rule, timeout=timeout), f"no alert {rule} for request {rid}")
    return a


# =========================================== plumbing ===========================================

def c_health(lab):
    st = run(["systemctl", "--user", "is-active", UNIT])[1].strip()
    if st != "active":
        raise Fail(f"unit {UNIT} is {st}")
    refused(raw("whoami", {}), "no-token")
    base = URL.rsplit("/", 1)[0]
    meta = json.loads(urllib.request.urlopen(base + "/.well-known/oauth-protected-resource/mcp", timeout=10).read())
    if meta.get("resource") != URL or meta.get("authorization_servers") != [O["ISSUER"]]:
        raise Fail(f"resource metadata does not name this server and its identity provider: {json.dumps(meta)[:160]}")
    r = who("reader")
    tok = r.token(READ)
    status, body, _ = agent.send(URL, {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, authorization="DPoP " + tok,
                                 proof=r.pk.proof("POST", URL, tok))
    tools = sorted(t["name"] for t in (body.get("result") or {}).get("tools", []))
    if status != 200 or tools != ["disable_push_token", "push_pressure", "whoami"]:
        raise Fail(f"tool list: {status} {tools}")
    print("MCPGATE_HEALTH_OK tools=3 unauthenticated=401 metadata=names_the_identity_provider")


def c_tests(lab):
    os.chdir(HERE)
    rc, out = run([sys.executable, "-m", "unittest", "test_gate"], timeout=120)
    m = re.search(r"Ran (\d+) tests", out)
    if rc or not m or int(m.group(1)) < 30 or "\nOK" not in out:
        raise Fail(out.strip().splitlines()[-1][:160] if out.strip() else "no test output")
    rc, mout = run([sys.executable, "mutate.py"], timeout=300)
    k = re.search(r"mutants=(\d+) killed=(\d+) survived=(\d+) not_applicable=(\d+)", mout)
    if rc or not k or k.group(1) != k.group(2) or int(k.group(1)) < 30 or k.group(4) != "0":
        raise Fail("mutation run: " + (mout.strip().splitlines()[-1][:160] if mout.strip() else "no output"))
    print(f"GATE_TESTS_OK ran={m.group(1)} planted_bugs_caught={k.group(2)}/{k.group(1)}")


def in_image(args, env=None, net=None, timeout=120):
    cmd = ["podman", "run", "--rm", "--userns", "keep-id:uid=10001,gid=10001", "-v", HERE + ":/app:ro,z"]
    cmd += ["--network", net] if net else []
    for k, v in (env or {}).items():
        cmd += ["-e", f"{k}={v}"]
    return run(cmd + [IMG] + args, timeout=timeout)


def c_sdk_alone(lab):
    rc, out = in_image(["python", "/app/sdk_alone.py"])
    line = next((l for l in out.splitlines() if l.startswith("SDK_ALONE_")), "SDK_ALONE_FAIL no output")
    if not line.startswith("SDK_ALONE_MEASURED"):
        raise Fail(line[:200])
    print(line)


def c_idp_policy(lab):
    r, p = who("reader"), who("responder")
    t = r.token(READ)
    c, h = jwt.decode(t, options={"verify_signature": False}), jwt.get_unverified_header(t)
    life = c["exp"] - c["iat"]
    if c.get("aud") != URL or c.get("scp") != [READ] or not (c.get("cnf") or {}).get("jkt") or life != 300 or h.get("alg") != "RS256":
        raise Fail(f"reader token: aud_ok={c.get('aud') == URL} scp={c.get('scp')} bound={bool(c.get('cnf'))} lifetime={life}")
    asked = {}
    for scope, issuer in ((DISABLE, None), (READ + " " + DISABLE, None), ("okta.users.read", None), ("openid", None), (READ, O["DECOY_ISSUER"])):
        try:
            got = jwt.decode(r.token(scope, issuer=issuer, fresh=True), options={"verify_signature": False}).get("scp")
            asked[scope + ("@other" if issuer else "")] = "GRANTED:" + ",".join(got)
        except agent.AuthError as e:
            asked[scope + ("@other" if issuer else "")] = (e.body or {}).get("error", str(e.status)) if isinstance(e.body, dict) else str(e.status)
    if any(v.startswith("GRANTED") for v in asked.values()):
        raise Fail(f"the reader was granted more than its scope: {asked}")
    both = jwt.decode(p.token(READ + " " + DISABLE), options={"verify_signature": False})
    if sorted(both.get("scp", [])) != [READ, DISABLE] or both.get("aud") != URL:
        raise Fail(f"responder token: {both.get('scp')}")
    # a bearer (unbound) token must not be obtainable at all: ask without a proof
    import urllib.parse
    now = int(time.time())
    url = O["ISSUER"] + "/v1/token"
    key = open(os.path.join(HERE, "keys", "reader.pem"), "rb").read()
    assertion = jwt.encode({"iss": r.client_id, "sub": r.client_id, "aud": url, "iat": now, "exp": now + 120, "jti": secrets.token_urlsafe(16)},
                           key, algorithm="RS256", headers={"kid": r.kid})
    status, body, _ = agent._http("POST", url, {"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
                                  urllib.parse.urlencode({"grant_type": "client_credentials", "scope": READ,
                                                          "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                                                          "client_assertion": assertion}).encode())
    if status == 200:
        raise Fail("the identity provider issued a token without a proof-of-possession key")
    print(f"IDP_POLICY_OK reader_scopes=1 reader_asked_for_more=refused_{len(asked)}_of_{len(asked)} responder_scopes=2 "
          f"token_lifetime=300s key_bound=yes token_without_key={status}:{(body or {}).get('error')}")


def c_sdk_client(lab):
    rid = tag()
    rc, out = in_image(["python", "/app/sdk_client.py", "nobody.here"], net="host", env={
        "ISSUER": O["ISSUER"], "RESOURCE": URL, "CLIENT_ID": O["READER_CLIENT_ID"], "KID": O["READER_KID"],
        "KEY_FILE": "/app/keys/reader.pem", "RID": rid})
    line = next((l for l in out.splitlines() if l.startswith("SDK_CLIENT_RESULT ")), None)
    if not line:
        raise Fail("the SDK client did not get an answer: " + out.strip()[-160:])
    r = json.loads(line.split(" ", 1)[1])
    if r["server"] != "mcp-gate" or r["is_error"] or len(r["tools"]) != 3 or r["answer"].get("person") != "nobody.here":
        raise Fail(line[:200])
    rule_for(rid, 100781)
    print("SDK_CLIENT_OK official_client=initialize+list_tools+call_tool key_bound_token=accepted audit=100781")


# ========================================= the chain =============================================

def c_chain(lab):
    u, ph = lab.user("mcp")
    src = lab.ip()
    for _ in range(6):
        lab.push(u, ip=src)
    need(wait_alert(u, 100763), f"the previous build did not raise 100763 for {u}: nothing to respond to")
    reader, responder = who("reader"), who("responder")
    r1, r2, r3 = tag(), tag(), tag()
    status, body, _ = reader.tool(URL, "push_pressure", {"person": u, "hours": 1}, rid=r1)
    seen = agent.result_of(body)
    sent = seen["events"].get("challenge_triggered", 0)
    if status != 200 or sent != 6:
        raise Fail(f"the reader agent saw {sent} pushes for {u}, 6 were sent")
    status, body, _ = responder.tool(URL, "disable_push_token", {"serial": ph.serial, "reason": "push burst, rule 100763"},
                                     scope=READ + " " + DISABLE, rid=r2)
    done = agent.result_of(body)
    tok = lab.api.admin("GET", "/token/?serial=" + ph.serial)["result"]["value"]["tokens"][0]
    tx, reply = lab.push(u, ip=src)
    if done != {"serial": ph.serial, "disabled": 1} or tok["active"] or tx:
        raise Fail(f"after the response: tool={done} token_active={tok['active']} push_still_sent={bool(tx)}")
    status, body, _ = responder.tool(URL, "disable_push_token", {"serial": "PIPU0000FFFF", "reason": "no such token"},
                                     scope=READ + " " + DISABLE, rid=r3)
    if not (body.get("result") or {}).get("isError"):
        pass                                                # disabling nothing returns 0; either is acceptable
    a = rule_for(r1, 100781)
    b = rule_for(r2, 100782)
    if f"client={reader.client_id}" not in data(a, "nhi_from") or f"client={responder.client_id}" not in data(b, "nhi_from"):
        raise Fail("the alerts do not name the two agents")
    print("WZ_CHAIN_OK pressure=100763 reader_saw_pushes=6 audit_read=100781 responder_disabled=1 audit_write=100782 "
          "push_after_response=not_sent alerts_name_each_agent=yes")


# ========================================== attacks ==============================================

def c_no_token(lab):
    rid = tag()
    refused(raw("whoami", {}, rid=rid), "no-token")
    rule_for(rid, 100783)
    print("WZ_NO_TOKEN_OK http=401 rule=100783")


def c_scope(lab):
    u, ph = lab.user("scope")
    reader = who("reader")
    rid = tag()
    status, body, _ = reader.tool(URL, "disable_push_token", {"serial": ph.serial, "reason": "reader trying the write tool"}, rid=rid)
    res = body.get("result") or {}
    text = " ".join(c.get("text", "") for c in res.get("content", []))
    tok = lab.api.admin("GET", "/token/?serial=" + ph.serial)["result"]["value"]["tokens"][0]
    if not res.get("isError") or DISABLE not in text or not tok["active"]:
        raise Fail(f"the reader's call was not refused cleanly: error={res.get('isError')} token_active={tok['active']}")
    a = rule_for(rid, 100784)
    if f"client={reader.client_id}" not in data(a, "nhi_from") or data(a, "nhi_path") != "disable_push_token":
        raise Fail("the alert does not name the agent and the tool")
    # and the identity provider would not have given it the scope either (asked, refused)
    try:
        reader.token(DISABLE, fresh=True)
        raise Fail("the identity provider granted the reader the write scope")
    except agent.AuthError:
        pass
    print("WZ_SCOPE_OK tool=refused token_still_active=yes rule=100784 names_agent_and_tool=yes scope_at_idp=refused")


def c_stolen(lab):
    """The thief has the reader's token (say, from a log or a proxy). It does not have the key."""
    reader = who("reader")
    tok = reader.token(READ)
    thief = agent.ProofKey()
    r1, r2, r3 = tag(), tag(), tag()
    refused(raw("push_pressure", {"person": "x"}, authorization="Bearer " + tok, rid=r1), "bound-token-sent-as-bearer")
    refused(raw("push_pressure", {"person": "x"}, authorization="DPoP " + tok, rid=r2), "no-proof")
    refused(raw("push_pressure", {"person": "x"}, authorization="DPoP " + tok, proof=thief.proof("POST", URL, tok), rid=r3), "proof-wrong-key")
    for rid in (r1, r2, r3):
        a = rule_for(rid, 100785)
        if f"client={reader.client_id}" not in data(a, "nhi_from"):
            raise Fail("the alert does not say whose token it was")
    status, body, _ = reader.tool(URL, "whoami", {})        # the owner, same token, still fine
    if status != 200:
        raise Fail("the owner was locked out by the thief's attempts")
    print("WZ_STOLEN_OK as_bearer=401 without_proof=401 thiefs_own_key=401 rule=100785 names_victim_client=yes owner_still_works=yes")


def c_replay(lab):
    """The thief also captured a whole request: token and proof."""
    reader = who("reader")
    tok = reader.token(READ)
    proof = reader.pk.proof("POST", URL, tok)
    r0, r1, r2, r3 = tag(), tag(), tag(), tag()
    status, _, _ = raw("whoami", {}, authorization="DPoP " + tok, proof=proof, rid=r0)
    if status != 200:
        raise Fail("the original request did not go through")
    refused(raw("whoami", {}, authorization="DPoP " + tok, proof=proof, rid=r1), "proof-replayed")
    other = reader.pk.proof("POST", O["DECOY_RESOURCE"], tok)                        # a proof the agent made for another server
    refused(raw("whoami", {}, authorization="DPoP " + tok, proof=other, rid=r2), "proof-wrong-request")
    old = reader.pk.proof("POST", URL, tok, iat=int(time.time()) - 600)
    refused(raw("whoami", {}, authorization="DPoP " + tok, proof=old, rid=r3), "proof-stale")
    for rid in (r1, r2, r3):
        rule_for(rid, 100786)
    print("WZ_REPLAY_OK same_proof_twice=401 proof_for_another_server=401 old_proof=401 rule=100786")


def c_other(lab):
    """A real token, from the same tenant, for the same client, with a valid proof: issued for a different resource."""
    p = who("responder")
    tok = p.token(READ + " " + DISABLE, issuer=O["DECOY_ISSUER"])
    c = jwt.decode(tok, options={"verify_signature": False})
    if c.get("aud") == URL or c.get("cid") != p.client_id:
        raise Fail("the decoy token is not what this check needs")
    rid = tag()
    status, body, _ = raw("disable_push_token", {"serial": "PIPU0000AAAA", "reason": "confused deputy"},
                          authorization="DPoP " + tok, proof=p.pk.proof("POST", URL, tok), rid=rid)
    why = (body or {}).get("error_description")
    if status != 401 or why not in ("wrong-issuer", "wrong-audience"):
        raise Fail(f"expected a refusal for a foreign token, got {status} {why}")
    rule_for(rid, 100787)
    print(f"WZ_OTHER_RESOURCE_OK http=401 reason={why} rule=100787 same_tenant=yes same_client=yes valid_proof=yes")


def c_forged(lab):
    from cryptography.hazmat.primitives.asymmetric import rsa
    reader = who("reader")
    real = reader.token(READ)
    c, h = jwt.decode(real, options={"verify_signature": False}), jwt.get_unverified_header(real)
    c2 = dict(c, scp=[READ, DISABLE])
    mine = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    self_signed = jwt.encode(c2, mine, algorithm="RS256", headers={"kid": h["kid"]})
    unsigned = jwt.encode(c2, None, algorithm="none", headers={"kid": h["kid"]})
    hd, pl, sg = real.split(".")
    tampered = hd + "." + jwt.utils.base64url_encode(json.dumps(c2).encode()).decode() + "." + sg
    rids = []
    for t in (self_signed, unsigned, tampered):
        rid = tag()
        rids.append(rid)
        refused(raw("disable_push_token", {"serial": "PIPU0000AAAA", "reason": "forged"}, authorization="DPoP " + t,
                    proof=reader.pk.proof("POST", URL, t), rid=rid), "bad-signature")
    for rid in rids:
        rule_for(rid, 100788)
    print("WZ_FORGED_OK self_signed=401 unsigned=401 scope_edited=401 rule=100788")


def c_expired(lab):
    reader = who("reader")
    tok = reader.token(READ, fresh=True)
    exp = jwt.decode(tok, options={"verify_signature": False})["exp"]
    status, _, _ = raw("whoami", {}, authorization="DPoP " + tok, proof=reader.pk.proof("POST", URL, tok))
    if status != 200:
        raise Fail("the fresh token was not accepted")
    time.sleep(max(0, exp - time.time()) + 2)
    rid = tag()
    refused(raw("whoami", {}, authorization="DPoP " + tok, proof=reader.pk.proof("POST", URL, tok), rid=rid), "expired")
    rule_for(rid, 100788)
    print("WZ_EXPIRED_OK fresh=200 after_five_minutes=401 rule=100788 lifetime=300s")


def c_probe(lab):
    rid = tag()
    for i in range(10):
        raw("whoami", {}, authorization="DPoP " + "x" * 20, rid=f"{rid}{i}")
    a = need(wait_alert("mcp_probe", 100789, timeout=80, pred=lambda x: pf._epoch(x.get("timestamp")) > time.time() - 120),
             "no alert 100789 after ten refusals")
    print(f"WZ_PROBE_OK refusals=10 rule=100789 fired_times={a.get('rule', {}).get('firedtimes', '?')}")


# ====================================== what it holds ============================================

def c_isolation(lab):
    rc, out = run(["podman", "inspect", CTR])
    try:
        c = json.loads(out)[0]
    except (ValueError, IndexError):
        raise Fail("the server container is not running")
    hc = c.get("HostConfig", {})
    mounts = {m["Destination"]: m.get("RW") for m in c.get("Mounts", [])}
    uid = run(["podman", "exec", CTR, "id", "-u"])[1].strip()
    if mounts != {"/app/gate.py": False} or (c.get("EffectiveCaps") or []) or not hc.get("ReadonlyRootfs") or uid == "0":
        raise Fail(f"container shape: mounts={sorted(mounts)} caps={len(c.get('EffectiveCaps') or [])} read_only={hc.get('ReadonlyRootfs')} uid={uid}")
    ports = sorted(f"{b[0].get('HostIp')}:{b[0].get('HostPort')}" for b in (hc.get("PortBindings") or {}).values())
    if ports != ["127.0.0.1:" + E["MCP_PORT"]]:
        raise Fail(f"published ports: {ports}")
    view = subprocess.run(["podman", "exec", CTR, "sh", "-c",
                           "env; tr '\\0' '\\n' < /proc/1/environ; find / -type f -size -2048k ! -path '/proc/*' ! -path '/sys/*' "
                           "! -path '/dev/*' ! -path '/usr/*' ! -path '/lib/*' -exec cat {} + 2>/dev/null"], capture_output=True, timeout=90).stdout
    adm = envfile(pf.E["OKTA_ADMIN_ENV"])
    pfe = pf.E
    foreign = {"identity provider admin token": adm.get("OKTA_TOKEN"), "MFA admin password": pfe.get("PI_ADMIN_PASSWORD"),
               "MFA database owner password": pfe.get("PI_DB_PASSWORD"), "MFA secret key": pfe.get("PI_SECRET_KEY"),
               "reader agent key": open(os.path.join(HERE, "keys", "reader.pem")).read().splitlines()[3],
               "responder agent key": open(os.path.join(HERE, "keys", "responder.pem")).read().splitlines()[3],
               "the other build's database password": pfe.get("PUSHWATCH_DB_PASSWORD")}
    seen = [k for k, v in foreign.items() if v and v.encode() in view]
    if seen or E["MCPGATE_DB_PASSWORD"].encode() not in view or len(view) < 10000:
        raise Fail(f"foreign secrets in the container: {seen}; control_found={E['MCPGATE_DB_PASSWORD'].encode() in view}")
    # the database login: four columns of one table
    def owner(sql):
        return set(pf.psql(sql)[1].split())
    tables = owner("select table_name||':'||privilege_type from information_schema.table_privileges where grantee = 'mcpgate_ro';")
    cols = owner("select table_name||'.'||column_name from information_schema.column_privileges where grantee = 'mcpgate_ro';")
    want = {"authentication_log." + c for c in ("username", "event_type", "endpoint", "timestamp")}
    def ro(sql):
        return run(["podman", "run", "--rm", "--network", pf.NET, "-e", "PGPASSWORD=" + E["MCPGATE_DB_PASSWORD"], "-e", "PGCONNECT_TIMEOUT=6",
                    pf.PG_IMG, "psql", "-h", pf.DB_CTR, "-U", "mcpgate_ro", "-d", "pi", "-X", "-tAc", sql], timeout=60)[1]
    reads = {"own columns": ro("select count(*) from authentication_log where username = 'x';").strip().isdigit(),
             "source address column": "permission denied" in ro("select source_ip from authentication_log limit 1;"),
             "whole row": "permission denied" in ro("select * from authentication_log limit 1;"),
             "token table": "permission denied" in ro("select serial from token limit 1;"),
             "write": bool(re.search("permission denied|read-only", ro("delete from authentication_log where id = -1;")))}
    if tables or cols != want or not all(reads.values()):
        raise Fail(f"database role: table_grants={sorted(tables)} columns={sorted(cols ^ want)} probes={[k for k, v in reads.items() if not v]}")
    # the MFA admin login: one right, tried against a real token
    u, ph = lab.user("iso")
    api = pf.Api(pf.PI_URL).login(E["PI_RESPONDER"], E["PI_RESPONDER_PASSWORD"])
    def tries(method, path, form=None):
        try:
            api.admin(method, path, form)
            return "ALLOWED"
        except pf.ApiError as e:
            return "refused" if "not allowed" in str(e) or "403" in str(e) else "error:" + str(e)[:60]
    probes = {"delete token": tries("DELETE", "/token/" + ph.serial), "enable token": tries("POST", "/token/enable", {"serial": ph.serial}),
              "reset fail counter": tries("POST", "/token/reset", {"serial": ph.serial}), "set PIN": tries("POST", "/token/setpin", {"serial": ph.serial, "otppin": "1"}),
              "read policies": tries("GET", "/policy/"), "write policy": tries("POST", "/policy/x-mcp-probe", {"scope": "admin", "action": "enable"}),
              "enrol token": tries("POST", "/token/init", {"type": "hotp", "genkey": "1", "user": u, "realm": "lab"}),
              "read audit log": tries("GET", "/audit/"), "read users": tries("GET", "/user/?realm=lab"), "unassign": tries("POST", "/token/unassign", {"serial": ph.serial})}
    listed = api.admin("GET", "/token/")["result"]["value"]["count"]
    wide = [k for k, v in probes.items() if v != "refused"]
    still = lab.api.admin("GET", "/token/?serial=" + ph.serial)["result"]["value"]["count"]
    if wide or listed != 0 or still != 1:
        raise Fail(f"the responder account can do more than disable: {wide} tokens_it_can_list={listed}")
    print(f"MCPGATE_ISOLATED container=read-only,no_capabilities,not_root,1_mount,loopback_port foreign_secrets=0_of_{len(foreign)} "
          f"db_role=4_columns_read_only mfa_admin=disable_only({len(probes)}_other_actions_refused,0_tokens_listable)")


def c_no_secrets(lab):
    reader = who("reader")
    rid = tag()
    tok = reader.token(READ, fresh=True)
    proof = reader.pk.proof("POST", URL, tok)
    raw("whoami", {}, authorization="DPoP " + tok, proof=proof, rid=rid)
    thief = agent.ProofKey()
    bad = thief.proof("POST", URL, tok)
    raw("whoami", {}, authorization="DPoP " + tok, proof=bad, rid=rid + "b")
    rule_for(rid, 100781)
    rule_for(rid + "b", 100785)
    # nothing secret is sent to the SIEM to search for: its mcp-gate lines are fetched and searched here
    rc, out = pf.siem(f"grep -F -- src=mcpgate {pf.ALERTS} | tail -n 3000; echo __END__", timeout=120)
    rc2, journal = run(["journalctl", "--user", "-u", UNIT, "--no-pager", "--since", "-15min"], timeout=60)
    if "__END__" not in out or rid not in out or rid not in journal:
        raise Fail("search control failed: this run's own request is not in what was fetched")
    values = [tok, tok.split(".")[2][:40], tok.split(".")[1][:60], proof.split(".")[2][:40], bad.split(".")[2][:40], bad.split(".")[1][:60],
              E["MCPGATE_DB_PASSWORD"], E["PI_RESPONDER_PASSWORD"]]
    hits = [i for i, v in enumerate(values) if v in out or v in journal]
    if hits or re.search(r"eyJ[A-Za-z0-9_-]{20,}", out + journal):
        raise Fail(f"secret material found (value indexes {hits})")
    print(f"MCPGATE_NO_SECRETS_OK searched={len(values)} values hits=0 jwt_shaped_strings=0 places=siem_alerts,server_log control_search=found")


def c_restart(lab):
    reader = who("reader")
    tok = reader.token(READ)
    proof = reader.pk.proof("POST", URL, tok)               # captured, never used, still inside its 60 seconds
    run(["podman", "kill", CTR], timeout=30)                # not a clean stop: the service has to come back by itself
    end = time.time() + 60
    while time.time() < end:
        time.sleep(2)
        try:
            if raw("whoami", {})[0] == 401:
                break
        except OSError:
            continue
    else:
        raise Fail("the service did not come back after its container was killed")
    rid = tag()
    refused(raw("whoami", {}, authorization="DPoP " + tok, proof=proof, rid=rid), "proof-stale")
    status, _, _ = reader.tool(URL, "whoami", {})
    if status != 200:
        raise Fail("a fresh request after the restart was not accepted")
    rule_for(rid, 100786)
    print("MCPGATE_RESTART_OK came_back_by_itself=yes proof_from_before_restart=401 fresh_request=200 rule=100786")


def c_fireup(lab):
    fu = os.path.expanduser("~/iam-fireup/fireup.sh")
    src = open(fu).read()
    start = re.search(r'^\s*bash "\$EXP/mcp-gate/up\.sh"', src, re.M)
    verify = re.search(r'^\s*\( cd "\$HERE" && for x in .*"MCPGATE-GATES\.md \d+"', src, re.M)
    rc, up = run(["bash", os.path.join(HERE, "up.sh")], timeout=240)
    rc2, out = run([fu, "status"], timeout=240)
    rows = [l for l in out.splitlines() if re.search(r"^\s+ok\s+.*mcp-gate", l, re.I)]
    down = [l for l in out.splitlines() if re.search(r"^\s+DOWN\s+.*mcp-gate", l, re.I)]
    if not start or not verify or rc or "MCPGATE_UP" not in up or len(rows) != 1 or down:
        raise Fail(f"start_line={bool(start)} verify_line={bool(verify)} bring_up_ok={'MCPGATE_UP' in up} rows_ok={len(rows)} rows_down={len(down)}")
    print("MCPGATE_IN_FIREUP rows_ok=1 start=wired verify=wired bring_up=MCPGATE_UP")


def c_regress(lab):
    exp = os.path.dirname(HERE)
    rc, pi = run([os.path.join(exp, "check.sh"), "privacyidea"], timeout=120)
    rc, ph = run([os.path.join(exp, "push-fatigue", "chk.sh"), "health"], timeout=120)
    rc, fw = run([os.path.join(exp, "push-fatigue", "chk.sh"), "forwarder"], timeout=120)
    rc, base = run([os.path.join(exp, "push-fatigue", "chk.sh"), "baseline"], timeout=180)   # the lab admin still has its rights
    toks = lab.api.admin("GET", "/token/?pagesize=1000")["result"]["value"]
    rc, users = run(["podman", "exec", pf.PI_CTR, "grep", "-c", "^pf-", "/var/lib/privacyidea/users"])
    pols = sorted(p["name"] for p in lab.api.admin("GET", "/policy/")["result"]["value"] if p["scope"] == "admin")
    bad = [n for n, ok in (("privacyidea_own_check", "PRIVACYIDEA_OK" in pi), ("push_lab_health", "PUSHLAB_HEALTH_OK" in ph),
                           ("push_forwarder", "FORWARDER_OK" in fw), ("push_lab_baseline", "BASELINE_OK" in base),
                           ("leftover_tokens", toks["count"] == 1), ("leftover_users", users.strip() == "0"),
                           ("admin_policies", pols == ["lab-admin-keeps-all-rights", "mcp-responder-may-only-disable"])) if not ok]
    if bad:
        raise Fail(" ".join(bad))
    print("MCPGATE_REGRESS_OK privacyidea_own_check=ok push_lab=ok lab_admin_rights=intact admin_policies=2 leftover_tokens=0 leftover_users=0")


CHECKS = {
    "health": (c_health, "MCPGATE_HEALTH"), "tests": (c_tests, "GATE_TESTS"), "sdk-alone": (c_sdk_alone, "SDK_ALONE"),
    "idp-policy": (c_idp_policy, "IDP_POLICY"), "sdk-client": (c_sdk_client, "SDK_CLIENT"), "wz-chain": (c_chain, "WZ_CHAIN"),
    "wz-no-token": (c_no_token, "WZ_NO_TOKEN"), "wz-scope": (c_scope, "WZ_SCOPE"), "wz-stolen": (c_stolen, "WZ_STOLEN"),
    "wz-replay": (c_replay, "WZ_REPLAY"), "wz-other": (c_other, "WZ_OTHER_RESOURCE"), "wz-forged": (c_forged, "WZ_FORGED"),
    "wz-expired": (c_expired, "WZ_EXPIRED"), "wz-probe": (c_probe, "WZ_PROBE"), "isolation": (c_isolation, "MCPGATE_ISOLATION"),
    "no-secrets": (c_no_secrets, "MCPGATE_NO_SECRETS"), "restart": (c_restart, "MCPGATE_RESTART"),
    "fireup": (c_fireup, "MCPGATE_FIREUP"), "regress": (c_regress, "MCPGATE_REGRESS"),
}


def main():
    name = sys.argv[1] if len(sys.argv) > 1 else ""
    if name not in CHECKS:
        print(__doc__)
        return 2
    fn, label = CHECKS[name]

    def stop(*_):
        raise Fail("interrupted")
    signal.signal(signal.SIGTERM, stop)
    lab, rc = None, 1
    try:
        lab = pf.Lab()
        fn(lab)
        rc = 0
    except Fail as e:
        print(f"{label}_FAIL {e}")
    except (pf.ApiError, agent.AuthError, OSError, KeyError, ValueError, RuntimeError, StopIteration, subprocess.TimeoutExpired) as e:
        print(f"{label}_FAIL {type(e).__name__}: {str(e)[:200]}")
    finally:
        if lab:
            try:
                lab.cleanup()
            except Exception as e:
                print(f"{label}_FAIL cleanup: {type(e).__name__}: {str(e)[:120]}")
                rc = 1
    return rc


if __name__ == "__main__":
    sys.exit(main())
