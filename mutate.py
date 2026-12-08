"""Are the tests any good? Plant one bug at a time in gate.py; every one must make a test fail."""
import pathlib, subprocess, sys, tempfile, shutil
src = pathlib.Path("gate.py").read_text()
tests = pathlib.Path("test_gate.py").read_text()
agent = pathlib.Path("agent.py").read_text()
M = [
 ("issuer not checked", 'if str(loose.get("iss", "")).rstrip("/") != self.issuer:', 'if False:'),
 ("unknown key accepted", 'if key is None or head.get("alg") != "RS256":', 'if head.get("alg") != "RS256":'),
 ("signature not verified", 'claims = jwt.decode(raw, key, algorithms=["RS256"], options={"verify_aud": False, "verify_exp": False, "verify_iat": False, "verify_nbf": False})', 'claims = loose'),
 ("audience not checked", 'if self.check_audience and self.resource not in', 'if False and self.resource not in'),
 ("audience always checked", 'if self.check_audience and self.resource not in', 'if self.resource not in'),
 ("expiry not checked", 'or claims["exp"] <= self.clock():', 'or False:'),
 ("expiry off by one", 'claims["exp"] <= self.clock()', 'claims["exp"] < self.clock()'),
 ("missing expiry accepted", 'if not isinstance(claims.get("exp"), (int, float)) or claims["exp"] <= self.clock():', 'if isinstance(claims.get("exp"), (int, float)) and claims["exp"] <= self.clock():'),
 ("unbound token accepted", '        if not jkt:\n            raise Denied("token-not-bound", client)\n', ''),
 ("bearer scheme accepted", '        if scheme.lower() != "dpop":\n            raise Denied("bound-token-sent-as-bearer", client)\n', ''),
 ("proof optional", 'if len(proofs) != 1:', 'if len(proofs) > 1:'),
 ("two proofs accepted", 'if len(proofs) != 1:', 'if len(proofs) < 1:'),
 ("proof typ not checked", 'if head.get("typ") != "dpop+jwt" or', 'if'),
 ("proof key not compared to the token", '        if mine != jkt:\n            raise Denied("proof-wrong-key", client)', '        if False:\n            pass'),
 ("proof signature not verified", 'p = jwt.decode(raw, jwt.PyJWK(jwk).key, algorithms=[head["alg"]],\n                           options={"verify_aud": False, "verify_exp": False, "verify_iat": False, "verify_nbf": False})', 'p = jwt.decode(raw, options={"verify_signature": False})'),
 ("method not checked", 'if p.get("htm") != method or', 'if'),
 ("url not checked", 'or not same_url(p["htu"], url):', 'or False:'),
 ("url host ignored", 'return (p.scheme.lower(), (p.hostname or "").lower(), port, p.path.rstrip("/") or "/")', 'return (p.scheme.lower(), port, p.path.rstrip("/") or "/")'),
 ("url path ignored", 'return (p.scheme.lower(), (p.hostname or "").lower(), port, p.path.rstrip("/") or "/")', 'return (p.scheme.lower(), (p.hostname or "").lower(), port)'),
 ("url scheme ignored", 'return (p.scheme.lower(), (p.hostname or "").lower(), port, p.path.rstrip("/") or "/")', 'return ((p.hostname or "").lower(), p.port, p.path.rstrip("/") or "/")'),
 ("token hash not checked", '        if p.get("ath") != b64u(hashlib.sha256(token.encode()).digest()):\n            raise Denied("proof-wrong-token", client)\n', ''),
 ("missing token hash accepted", 'if p.get("ath") != b64u(', 'if p.get("ath") and p.get("ath") != b64u('),
 ("freshness not checked", 'or abs(now - p["iat"]) > self.window or', 'or'),
 ("future proofs accepted", 'abs(now - p["iat"]) > self.window', 'now - p["iat"] > self.window'),
 ("proofs from before the start believed", ' or p["iat"] < self.born:', ':'),
 ("replay not remembered", '            self.seen[jti] = p["iat"] + self.window + 1\n', ''),
 ("replay not refused", '            if jti in self.seen:\n                raise Denied("proof-replayed", client)\n', ''),
 ("replay memory never emptied", '            while self.seen and next(iter(self.seen.values())) < now:\n                self.seen.popitem(last=False)\n', ''),
 ("replay memory emptied too early", 'self.seen[jti] = p["iat"] + self.window + 1', 'self.seen[jti] = p["iat"] - 1'),
 ("replay memory unbounded", '            if len(self.seen) >= self.seen_max:', '            if False:'),
 ("short jti accepted", 'if not isinstance(jti, str) or not 8 <= len(jti) <= 128:', 'if not isinstance(jti, str):'),
 ("thumbprint uses every member", 'doc = json.dumps({k: jwk[k] for k in need}, separators=(",", ":"), sort_keys=True)', 'doc = json.dumps(jwk, separators=(",", ":"), sort_keys=True)'),
 ("audit line lets input add fields", 'return re.sub(r"[^A-Za-z0-9_.:@\\[\\]/+*-" + re.escape(extra) + "]", "_", str(value or ""))[:limit] or "-"', 'return str(value or "")[:limit] or "-"'),
]
killed = survived = bad = 0
for name, a, b in M:
    if src.count(a) < 1:
        print("  NOT APPLICABLE:", name); bad += 1; continue
    d = tempfile.mkdtemp()
    pathlib.Path(d, "gate.py").write_text(src.replace(a, b, 1))
    pathlib.Path(d, "test_gate.py").write_text(tests)
    pathlib.Path(d, "agent.py").write_text(agent)
    r = subprocess.run([sys.executable, "-m", "unittest", "test_gate"], cwd=d, capture_output=True, text=True)
    shutil.rmtree(d)
    if r.returncode == 0:
        survived += 1; print("  SURVIVED:", name)
    else:
        killed += 1
print(f"mutants={len(M)} killed={killed} survived={survived} not_applicable={bad}")
