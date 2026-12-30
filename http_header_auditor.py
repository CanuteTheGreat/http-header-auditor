#!/usr/bin/env python3
"""
http-header-auditor: a stdlib-only, zero-dependency live HTTP security header
scanner for Errant Solutions (errant.solutions).

Fetches one or more URLs and reports on the presence/quality of security-
relevant HTTP response headers, without needing any API keys, browser, or
third-party service. Designed to be run from any machine with network access
and Python 3, no pip installs required.

Checks performed:
  - Strict-Transport-Security (HSTS): present? includeSubDomains? max-age long
    enough? preload-list eligible (1 year + includeSubDomains + preload)?
  - X-Content-Type-Options: nosniff present?
  - X-Frame-Options / frame-ancestors (CSP): clickjacking protection present?
  - Content-Security-Policy: present? overly permissive (unsafe-inline / * )?
  - Referrer-Policy: present and reasonably strict?
  - Permissions-Policy: present?
  - Server / X-Powered-By: version-revealing headers leaking stack info?
  - Set-Cookie: Secure / HttpOnly / SameSite flags, and the __Host- / __Secure-
    prefix rules, on every cookie set
  - CORS: Access-Control-Allow-Origin echoing any origin with credentials, or '*'
  - Cross-Origin-Opener/Embedder/Resource-Policy
  - Subresource Integrity on cross-origin scripts and stylesheets in the page
  - Redirects: does http:// redirect to https://, on the same host first?

Every URL gets an Observatory-style score (start at 100, penalties, bonuses
once the score is 90+) and a grade from A+ to F.

Output: human-readable report by default, or --json for machine-readable output (one object
with schema_version, tool, version, exit_code and results), --quiet for no stdout at all.
Exit codes (docs/CLI-CONTRACT.md): 0 = nothing at or above --fail-on (default: high = MISSING
or FAIL; old value "missing") and the grade meets --fail-on-grade, 1 = otherwise, 2 = bad usage,
or (legacy, kept) a target couldn't be fetched at all (when nothing else failed), 3 = unexpected
runtime error.

No third-party libraries. Uses only urllib from the Python standard library.
"""

__version__ = "2.1.0"

import argparse
import html.parser
import json
import re
import sys
import ssl
import urllib.parse
import urllib.request
import urllib.error


USER_AGENT = "http-header-auditor/1.0 (+https://errant.solutions)"


PROBE_ORIGIN = "https://http-header-auditor.invalid"
GRADES = [(100, "A+"), (90, "A"), (85, "A-"), (80, "B+"), (70, "B"), (65, "B-"), (60, "C+"), (50, "C"),
          (45, "C-"), (40, "D+"), (30, "D"), (25, "D-"), (-10 ** 9, "F")]
GRADE_ORDER = [g for _, g in GRADES]


def grade_for(score):
    return next(g for floor, g in GRADES if score >= floor)


def fetch(url, timeout=10, allow_redirects=True, want_body=False):
    """Fetch a URL, return (final_url, status, headers_dict, redirect_chain[, body])."""
    r = _fetch(url, timeout, allow_redirects)
    return r if want_body else r[:4]


def _fetch(url, timeout=10, allow_redirects=True):
    redirect_chain = []
    current_url = url
    ctx = ssl.create_default_context()

    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            redirect_chain.append((req.full_url, code, newurl))
            if not allow_redirects:
                return None
            return super().redirect_request(req, fp, code, msg, headers, newurl)

    opener = urllib.request.build_opener(NoRedirect, urllib.request.HTTPSHandler(context=ctx))
    req = urllib.request.Request(current_url, headers={"User-Agent": USER_AGENT, "Origin": PROBE_ORIGIN})
    try:
        resp = opener.open(req, timeout=timeout)
        final_url = resp.geturl()
        status = resp.status
        headers = list(resp.getheaders())  # list of pairs: Set-Cookie may repeat
        body = resp.read(2 * 1024 * 1024)
        resp.close()
        return final_url, status, headers, redirect_chain, body
    except urllib.error.HTTPError as e:
        headers = list(e.headers.items()) if e.headers else []
        try:
            body = e.read(2 * 1024 * 1024)
        except Exception:
            body = b""
        return e.url or current_url, e.code, headers, redirect_chain, body
    except Exception as e:
        reason = getattr(e, "reason", None) or e
        return None, str(reason), [], redirect_chain, b""


def norm_headers(headers):
    """Case-insensitive header lookup dict (repeated headers joined with ', ')."""
    out = {}
    for k, v in headers:
        k = k.lower()
        out[k] = out[k] + ", " + v if k in out else v
    return out


def check_hsts(h):
    val = h.get("strict-transport-security")
    if not val:
        return {"header": "Strict-Transport-Security", "status": "MISSING", "score": -20,
                "detail": "No HSTS header -- browsers will allow plain HTTP on this host."}
    max_age = None
    for part in val.split(";"):
        part = part.strip()
        if part.lower().startswith("max-age="):
            try:
                max_age = int(part.split("=", 1)[1].strip().strip('"'))
            except ValueError:
                pass
    directives = [d.strip().lower() for d in val.split(";")]
    include_sub = "includesubdomains" in directives
    preload = "preload" in directives
    issues = []
    score = 0
    if max_age is None:
        issues.append("no max-age directive")
        score = -20
    elif max_age == 0:
        issues.append("max-age=0 tells browsers to forget HSTS for this host (HSTS is off)")
        score = -20
    elif max_age < 15552000:  # 180 days
        issues.append(f"max-age={max_age}s is under 180 days (recommended >=15552000)")
        score = -10
    if not include_sub:
        issues.append("missing includeSubDomains")
    eligible = bool(max_age and max_age >= 31536000 and include_sub and preload)
    if issues:
        return {"header": "Strict-Transport-Security", "status": "WEAK", "score": score, "preload_eligible": False,
                "detail": f"Present but: {'; '.join(issues)}. Raw: {val}"}
    need = [w for w, ok in (("max-age>=31536000", max_age >= 31536000), ("the preload directive", preload)) if not ok]
    note = " (preload-list eligible: 1 year, includeSubDomains, preload)" if eligible else (
        " (not preload-eligible: needs %s)" % " and ".join(need))
    return {"header": "Strict-Transport-Security", "status": "OK", "score": 5 if eligible else 0,
            "bonus": eligible, "preload_eligible": eligible, "detail": val + note}


def check_simple_present(h, header_name, expected_substr=None, friendly=None, missing_score=0):
    val = h.get(header_name.lower())
    friendly = friendly or header_name
    if not val:
        return {"header": header_name, "status": "MISSING", "score": missing_score,
                "detail": f"No {friendly} header present."}
    if expected_substr and expected_substr.lower() not in val.lower():
        return {"header": header_name, "status": "WEAK", "score": missing_score,
                "detail": f"Present but does not contain '{expected_substr}'. Raw: {val}"}
    return {"header": header_name, "status": "OK", "score": 0, "detail": val}


STRICT_REFERRERS = {"no-referrer", "same-origin", "strict-origin", "strict-origin-when-cross-origin"}


def check_referrer(h):
    val = h.get("referrer-policy")
    if not val:
        return {"header": "Referrer-Policy", "status": "MISSING", "score": 0, "detail": "No Referrer-Policy header present."}
    last = [v.strip().lower() for v in val.split(",") if v.strip()][-1:]  # browsers use the last value they know
    if last and last[0] in ("unsafe-url", "no-referrer-when-downgrade"):
        return {"header": "Referrer-Policy", "status": "WEAK", "score": -5,
                "detail": f"'{last[0]}' sends full URLs to other sites. Raw: {val}"}
    if last and last[0] in STRICT_REFERRERS:
        return {"header": "Referrer-Policy", "status": "OK", "score": 5, "bonus": True, "detail": val}
    known = {v.strip().lower() for v in val.split(",")} & (STRICT_REFERRERS | {"origin", "origin-when-cross-origin"})
    if not known:
        return {"header": "Referrer-Policy", "status": "WEAK", "score": -5,
                "detail": f"no valid policy value, browsers ignore it. Raw: {val}"}
    return {"header": "Referrer-Policy", "status": "OK", "score": 0, "detail": val}


def csp_directives(csp):
    """{'script-src': ["'self'", ...], ...}; the first occurrence of a directive wins (CSP3)."""
    out = {}
    for directive in (csp or "").lower().split(";"):
        tokens = directive.split()
        if tokens and tokens[0] not in out:
            out[tokens[0]] = tokens[1:]
    return out


def check_frame_protection(h):
    raw_xfo = h.get("x-frame-options")
    # only DENY and SAMEORIGIN do anything in current browsers (ALLOW-FROM and junk are ignored)
    xfo = raw_xfo if raw_xfo and raw_xfo.split(",")[0].strip().lower() in ("deny", "sameorigin") else None
    fa = csp_directives(h.get("content-security-policy")).get("frame-ancestors")
    has_frame_ancestors = fa is not None and not any(t in ("*", "http:", "https:") for t in fa)
    if raw_xfo and not xfo and not has_frame_ancestors:
        return {"header": "X-Frame-Options / frame-ancestors", "status": "MISSING", "score": -20,
                "detail": f"X-Frame-Options '{raw_xfo}' is not DENY or SAMEORIGIN, so browsers ignore it "
                          f"(no clickjacking protection)"}
    if fa is not None and not has_frame_ancestors and not xfo:
        return {"header": "X-Frame-Options / frame-ancestors", "status": "MISSING", "score": -20,
                "detail": "CSP frame-ancestors allows any site to frame the page (no clickjacking protection)"}
    if xfo or has_frame_ancestors:
        detail = []
        if xfo:
            detail.append(f"X-Frame-Options: {xfo}")
        if has_frame_ancestors:
            detail.append("CSP frame-ancestors directive present")
        return {"header": "X-Frame-Options / frame-ancestors", "status": "OK", "score": 5 if has_frame_ancestors else 0,
                "bonus": has_frame_ancestors, "detail": "; ".join(detail)}
    return {"header": "X-Frame-Options / frame-ancestors", "status": "MISSING", "score": -20,
            "detail": "No clickjacking protection (neither X-Frame-Options nor CSP frame-ancestors)."}


def check_csp(h):
    csp = h.get("content-security-policy")
    if not csp:
        return {"header": "Content-Security-Policy", "status": "MISSING", "score": -25,
                "detail": "No CSP header -- no defense-in-depth against XSS/injection."}
    # judged like the Observatory: what matters is what scripts may run (script-src, else default-src);
    # 'unsafe-inline' only in style-src is not a script hole, and a nonce or hash makes browsers
    # ignore 'unsafe-inline' for scripts
    d = csp_directives(csp)
    scripts = d.get("script-src", d.get("default-src"))
    issues, score = [], 0
    if scripts is not None:
        nonce_or_hash = any(t.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for t in scripts)
        if "'unsafe-inline'" in scripts and not nonce_or_hash:
            issues.append("allows 'unsafe-inline' scripts")
            score = -20
        if "'unsafe-eval'" in scripts:
            issues.append("allows 'unsafe-eval'")
            score = min(score, -10)
    for name in ("default-src", "script-src"):
        if name in d and any(t in ("*", "http:", "https:", "data:") for t in d[name]):
            issues.append(f"{name} is wildcard '*'" if "*" in d[name] else f"{name} allows any host by scheme")
            score = -20
    if scripts is None:
        issues.append("no script-src or default-src, so scripts are unrestricted")
        score = -20
    if issues:
        return {"header": "Content-Security-Policy", "status": "WEAK", "score": score,
                "detail": f"Present but permissive: {'; '.join(issues)}. Raw: {csp}"}
    if any("'unsafe-inline'" in v for v in d.values()):
        return {"header": "Content-Security-Policy", "status": "OK", "score": 0,
                "detail": csp + " ('unsafe-inline' for styles only)"}
    strict = d.get("default-src") == ["'none'"]
    return {"header": "Content-Security-Policy", "status": "OK", "score": 10 if strict else 5, "bonus": True,
            "detail": csp + (" (default-src 'none')" if strict else "")}


def check_server_leak(h):
    server = h.get("server", "")
    xpb = h.get("x-powered-by", "")
    issues = []
    if server and any(c.isdigit() for c in server):
        issues.append(f"Server header reveals version: '{server}'")
    if xpb:
        issues.append(f"X-Powered-By header present: '{xpb}'")
    if issues:
        return {"header": "Server / X-Powered-By", "status": "INFO", "score": 0,
                "detail": "; ".join(issues)}
    return {"header": "Server / X-Powered-By", "status": "OK", "score": 0,
            "detail": "No version-revealing Server/X-Powered-By headers."}


SESSION_WORDS = {"sid", "sess", "session", "sessionid", "sessid", "auth", "token", "login", "jwt", "jsessionid",
                 "phpsessid", "aspsessionid", "remember"}
CSRF_WORDS = {"csrf", "xsrf", "csrftoken", "xsrftoken"}


def looks_like_session(name):
    """By name tokens (PHPSESSID, connect.sid, laravel_session, ASP.NET_SessionId, auth_token...),
    not substrings ('consider', 'author' are not sessions). CSRF tokens are excluded: frameworks
    (Django, Angular) need scripts to read them."""
    words = [w.lower() for w in re.findall(r"[A-Z]?[a-z0-9]+|[A-Z]+(?![a-z])", name)]
    if not words or any(w in CSRF_WORDS for w in words) or name.lower().replace("-", "").replace("_", "") in CSRF_WORDS:
        return False
    return any(w in SESSION_WORDS or w.endswith(("sessid", "sessionid")) for w in words)


def check_cookies(headers_raw, https=True, hsts=False):
    """headers_raw is the list of (name, value) pairs, so every Set-Cookie header
    is audited, not just the last one."""
    cookies = [v for k, v in headers_raw if k.lower() == "set-cookie"]
    if not cookies:
        return {"header": "Set-Cookie", "status": "INFO", "detail": "No cookies set.", "score": 0}
    # scored like the Observatory: the worst single problem counts (not a sum), a missing Secure
    # flag costs less when HSTS keeps the cookie off plain HTTP anyway, session cookies are held
    # to Secure + HttpOnly, and +5 when every cookie is fine and has a valid SameSite
    findings, penalties, all_samesite = [], [], True
    for c in cookies:
        parts = [p.strip() for p in c.split(";")]
        name = parts[0].split("=", 1)[0].strip()
        attrs = {p.split("=", 1)[0].strip().lower(): (p.split("=", 1)[1].strip() if "=" in p else "")
                 for p in parts[1:] if p}
        session = looks_like_session(name)
        missing = [flag for flag in ("Secure", "HttpOnly", "SameSite") if flag.lower() not in attrs]
        notes, before = [], len(penalties)
        samesite = attrs.get("samesite")
        if samesite is None or samesite.lower() not in ("strict", "lax", "none"):
            all_samesite = False
        if samesite is not None and samesite.lower() not in ("strict", "lax", "none"):
            notes.append(f"SameSite={samesite} is not Strict, Lax or None")
            penalties.append(-20)
        if (samesite or "").lower() == "none" and "secure" not in attrs:
            notes.append("SameSite=None without Secure is rejected by browsers")
        if name.startswith("__Host-") and ("secure" not in attrs or attrs.get("path") != "/" or "domain" in attrs):
            notes.append("__Host- prefix requires Secure, Path=/ and no Domain (browsers drop it)")
            penalties.append(-20)
        elif name.startswith("__Secure-") and "secure" not in attrs:
            notes.append("__Secure- prefix requires Secure (browsers drop it)")
            penalties.append(-20)
        if https and "secure" not in attrs:
            penalties.append((-10 if hsts else -40) if session else (-5 if hsts else -20))
        if "httponly" not in attrs and session:
            notes.append("looks like a session cookie but is readable by scripts")
            penalties.append(-30)
        if missing or notes:
            findings.append(f"cookie '{name}' missing: {', '.join(missing)}" if missing else f"cookie '{name}'")
            if notes:
                findings[-1] += " (" + "; ".join(notes) + ")"
            elif missing == ["HttpOnly"] and len(penalties) == before:
                findings[-1] += " (fine for a non-session cookie scripts need)"
        else:
            findings.append(f"cookie '{name}' OK")
    out = {"header": "Set-Cookie", "status": "WEAK" if penalties else "OK", "detail": "; ".join(findings),
           "score": min(penalties) if penalties else 0}
    if not penalties and all_samesite:
        out["score"], out["bonus"] = 5, True
    return out


def check_cors(h):
    acao = h.get("access-control-allow-origin", "").strip()
    creds = h.get("access-control-allow-credentials", "").strip().lower() == "true"
    if not acao:
        return {"header": "CORS", "status": "OK", "score": 0, "detail": "No Access-Control-Allow-Origin for a foreign Origin."}
    if acao == PROBE_ORIGIN or (acao == "null"):
        return {"header": "CORS", "status": "FAIL" if creds else "WEAK", "score": -50 if creds else -20,
                "detail": f"Access-Control-Allow-Origin echoes an arbitrary Origin ({acao})"
                          + (" WITH credentials -- any site can read authenticated responses" if creds else "")}
    if acao == "*":
        return {"header": "CORS", "status": "INFO", "score": 0,
                "detail": "Access-Control-Allow-Origin: * (fine for public content; never for anything per-user)"}
    return {"header": "CORS", "status": "OK", "score": 0, "detail": f"Access-Control-Allow-Origin: {acao}"}


def check_cross_origin_isolation(h):
    present = {n: h.get(n.lower()) for n in ("Cross-Origin-Opener-Policy", "Cross-Origin-Embedder-Policy",
                                             "Cross-Origin-Resource-Policy") if h.get(n.lower())}
    if not present:
        return {"header": "COOP / COEP / CORP", "status": "INFO", "score": 0,
                "detail": "None of Cross-Origin-Opener/Embedder/Resource-Policy set (optional hardening)."}
    weak = [k for k, v in present.items() if v.split(";")[0].strip().lower() in ("unsafe-none", "cross-origin")]
    return {"header": "COOP / COEP / CORP", "status": "OK", "score": 0,
            "detail": "; ".join(f"{k}: {v}" for k, v in present.items())
                      + (f" ({', '.join(weak)} explicitly permissive)" if weak else "")}


class _Subresources(html.parser.HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.items = []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "script" and a.get("src"):
            self.items.append(("script", a["src"], "integrity" in a))
        elif tag == "link" and "stylesheet" in (a.get("rel") or "").lower() and a.get("href"):
            self.items.append(("stylesheet", a["href"], "integrity" in a))


def check_sri(final_url, h, body):
    ctype = h.get("content-type", "").lower()
    text = body.decode("utf-8", "replace") if body else ""
    if "html" not in ctype and not text.lstrip()[:15].lower().startswith(("<!doctype html", "<html")):
        return {"header": "Subresource Integrity", "status": "INFO", "score": 0, "detail": "Not an HTML page."}
    p = _Subresources()
    try:
        p.feed(text)
    except Exception:
        pass
    host = urllib.parse.urlsplit(final_url).netloc.lower()
    external = []
    for kind, ref, has_integrity in p.items:
        full = urllib.parse.urljoin(final_url, ref)
        parts = urllib.parse.urlsplit(full)
        if parts.netloc.lower() != host:
            external.append((kind, full, parts.scheme, has_integrity))
    if not external:
        return {"header": "Subresource Integrity", "status": "OK", "score": 0,
                "detail": "No cross-origin scripts or stylesheets."}
    insecure = [u for _, u, scheme, _ in external if scheme == "http"]
    unprotected = [u for _, u, scheme, ok in external if not ok and scheme != "http"]
    if insecure:
        return {"header": "Subresource Integrity", "status": "FAIL", "score": -50,
                "detail": "Cross-origin resources loaded over plain HTTP: " + ", ".join(insecure)}
    if unprotected:
        return {"header": "Subresource Integrity", "status": "WEAK", "score": -5,
                "detail": "Cross-origin resources without an integrity= hash: " + ", ".join(unprotected)}
    return {"header": "Subresource Integrity", "status": "OK", "score": 5, "bonus": True,
            "detail": f"All {len(external)} cross-origin scripts/stylesheets carry integrity= hashes."}


def score_checks(checks):
    base = 100 + sum(c.get("score", 0) for c in checks if not c.get("bonus"))
    bonus = sum(c.get("score", 0) for c in checks if c.get("bonus"))
    total = base + bonus if base >= 90 else base
    return total, grade_for(total)


def audit_url(url, timeout=10):
    result = {"url": url, "checks": []}

    https_url = url
    if url.startswith("http://"):
        https_url = "https://" + url[len("http://"):]

    final_url, status, headers_raw, redirects, body = fetch(https_url, timeout=timeout, want_body=True)
    if final_url is None:
        result["error"] = f"Could not fetch {https_url} (connection/SSL error: {status})."
        return result

    h = norm_headers(headers_raw)
    result["final_url"] = final_url
    result["status_code"] = status

    result["checks"].append(check_hsts(h))
    result["checks"].append(check_simple_present(h, "X-Content-Type-Options", "nosniff", missing_score=-5))
    result["checks"].append(check_frame_protection(h))
    result["checks"].append(check_csp(h))
    result["checks"].append(check_referrer(h))
    result["checks"].append(check_simple_present(h, "Permissions-Policy"))
    result["checks"].append(check_server_leak(h))
    hsts_check = result["checks"][0]
    result["checks"].append(check_cookies(headers_raw, final_url.startswith("https://"),
                                          hsts=hsts_check["status"] == "OK" or hsts_check["score"] == 0))
    result["checks"].append(check_cors(h))
    result["checks"].append(check_cross_origin_isolation(h))
    result["checks"].append(check_sri(final_url, h, body))

    # HTTP -> HTTPS redirect check. For an https:// URL the plain-HTTP twin is
    # derived on port 80 (skipped when the URL names a non-default port, since the
    # matching HTTP port can't be known).
    http_url = None
    if url.startswith("http://"):
        http_url = url
    elif url.startswith("https://"):
        netloc = urllib.parse.urlsplit(url).netloc
        if ":" not in netloc.rsplit("]", 1)[-1]:
            http_url = "http://" + url[len("https://"):]
    if http_url:
        http_final, http_status, _, http_redirects = fetch(http_url, timeout=timeout)
        host = urllib.parse.urlsplit(http_url).hostname
        first = urllib.parse.urlsplit(http_redirects[0][2]) if http_redirects else None
        if http_final and http_final.startswith("https://") and first is not None and (
                first.scheme != "https" or first.hostname != host):
            result["checks"].append({"header": "HTTP->HTTPS redirect", "status": "WEAK", "score": -5,
                                      "detail": f"http:// ends at {http_final}, but the first redirect goes to "
                                                f"{http_redirects[0][2]} -- redirect to https://{host} first so "
                                                f"the browser can pick up HSTS for this host"})
        elif http_final and http_final.startswith("https://"):
            result["checks"].append({"header": "HTTP->HTTPS redirect", "status": "OK", "score": 0,
                                      "detail": f"http:// redirects to {http_final}"})
        elif http_final is None:
            result["checks"].append({"header": "HTTP->HTTPS redirect", "status": "INFO", "score": 0,
                                      "detail": f"Plain HTTP not served ({http_status}) -- nothing to redirect."})
        else:
            result["checks"].append({"header": "HTTP->HTTPS redirect", "status": "MISSING", "score": -20,
                                      "detail": f"Plain HTTP does not redirect to HTTPS (HTTP {http_status} "
                                                f"at {http_final})."})

    result["score"], result["grade"] = score_checks(result["checks"])
    return result


def print_report(results):
    for r in results:
        print(f"\n=== {r['url']} ===")
        if "error" in r:
            print(f"  ERROR: {r['error']}")
            continue
        print(f"  Final URL: {r.get('final_url')}  (HTTP {r.get('status_code')})")
        print(f"  Grade: {r['grade']}  (score {r['score']}/100)")
        for c in r["checks"]:
            marker = {"OK": "[OK]  ", "MISSING": "[MISS]", "WEAK": "[WEAK]", "INFO": "[INFO]",
                      "FAIL": "[FAIL]"}.get(c["status"], "[??]")
            pts = f" ({c['score']:+d})" if c.get("score") else ""
            print(f"  {marker} {c['header']}: {c['detail']}{pts}")


ERRANT_CLI_INFO = {  # read by ci/gen_tools_table.py and ci/conformance.py (docs/CLI-STANDARD.md)
    "network": True,
    "unreachable_exit": 2,
    "fail_on_aliases": {"missing": "high", "weak": "medium"},
    "legacy_flags": ["--fail-on-any-missing", "--fail-on-missing-hsts"],
    "no_fail_on": None,
}
FAIL_ON_ALIASES = ERRANT_CLI_INFO["fail_on_aliases"]
# severity of a check status: MISSING and FAIL are high, WEAK is medium; OK and INFO are not findings
# (nothing is rated low, so "low" fails on the same checks as "medium")
STATUS_SEVERITY = {"MISSING": "high", "FAIL": "high", "WEAK": "medium"}

EXAMPLES = """\
Examples:
  $ http-header-auditor https://example.com
  $ http-header-auditor https://example.com --fail-on medium
  $ http-header-auditor https://example.com --fail-on-grade B --json
  $ http-header-auditor --timeout 5 https://example.com https://example.org

Failing:
  Severity of a check: MISSING and FAIL are high, WEAK is medium, OK and INFO
  are no finding (nothing is rated low, so low = medium). --fail-on values:
    high    exit 1 on a MISSING or FAIL check (default)
    medium  also on a WEAK check
    low     same as medium
    never   findings never fail
  Old values: missing = high, weak = medium. Old flags (still work, same exit
  code): --fail-on-any-missing = --fail-on high, even with --fail-on never;
  --fail-on-missing-hsts exits 1 on a missing HSTS even with --fail-on never.

Exit codes:
  0  no finding at or above --fail-on and the grade meets --fail-on-grade
  1  a finding at or above --fail-on, or a grade below --fail-on-grade
  2  usage error; also (legacy, removed in the next major version, not before
     2027-07-01) a target could not be fetched and nothing else failed
  3  unexpected error
"""


def build_parser():
    ap = ErrantParser(
        prog="http-header-auditor",
        description="Audit the security headers of live web sites and grade them A+ to F.",
        epilog=EXAMPLES)
    ap.add_argument("--version", action="version", version="%(prog)s " + __version__)
    tgt = ap.add_argument_group("Target")
    tgt.add_argument("urls", nargs="+", metavar="URL", help="one or more URLs to audit (https:// or http://)")
    out = ap.add_argument_group("Output")
    out.add_argument("--json", action="store_true", help="print one JSON document instead of text")
    out.add_argument("-q", "--quiet", action="store_true",
                     help="print nothing on stdout; the exit code (and errors on stderr) are the result")
    fail = ap.add_argument_group("Failing")
    errant_add_fail_on(fail, "high", FAIL_ON_ALIASES, what="a check")
    fail.add_argument("--fail-on-grade", metavar="GRADE", choices=GRADE_ORDER,
                      help="also exit 1 when a URL's grade is worse than GRADE (e.g. B)")
    fail.add_argument("--fail-on-missing-hsts", action="store_true", help=argparse.SUPPRESS)
    fail.add_argument("--fail-on-any-missing", action="store_true", help=argparse.SUPPRESS)
    net = ap.add_argument_group("Network")
    errant_add_timeout(net, 10.0, "each request")
    return ap


# BEGIN errant_cli
# Shared command-line block of the Errant Solutions free tools (stdlib only; tested on Python 3.7 to 3.14).
# Source of truth: errant-solutions-web/ci/errant_cli.py. It is vendored between the BEGIN/END markers
# into every single-file tool by ci/sync-errant-cli.py: do not edit the copy in a tool, edit the source
# and run the sync. Standard: errant-solutions-web/docs/CLI-STANDARD.md.
import argparse as _ec_argparse
import difflib as _ec_difflib
import os as _ec_os
import re as _ec_re
import shutil as _ec_shutil
import sys as _ec_sys
import textwrap as _ec_textwrap

ERRANT_CLI_VERSION = 1
ERRANT_HELP_COLUMNS = 80
ERRANT_FAIL_ON = ("high", "medium", "low", "never")


def errant_error(prog, what, todo):
    """The one error style: `<command>: error: <what> (<what to do>)` on stderr. Returns the line."""
    line = "%s: error: %s (%s)" % (prog, what, todo)
    print(line, file=_ec_sys.stderr)
    return line


def errant_selftest():
    """Call first thing in main(): ERRANT_SELFTEST_CRASH=1 forces an unexpected error, so exit code 3 is testable."""
    if _ec_os.environ.get("ERRANT_SELFTEST_CRASH"):
        raise RuntimeError("forced by ERRANT_SELFTEST_CRASH")


def errant_unexpected(prog, exc):
    """The one line for an unexpected error (no traceback); returns the exit code 3."""
    errant_error(prog, "unexpected %s: %s" % (type(exc).__name__, exc),
                 "this is a bug in %s, please report it at https://errant.solutions/contact.html" % prog)
    return 3


def errant_legacy_exit(code, reason):
    """One stderr line for an exit code kept for existing scripts, e.g. `exit 2 (legacy: unreachable target)`."""
    print("exit %d (legacy: %s)" % (code, reason), file=_ec_sys.stderr)


def errant_positive_seconds(text):
    try:
        value = float(text)
    except ValueError:
        value = 0.0
    if not value > 0 or value != value or value == float("inf"):
        raise _ec_argparse.ArgumentTypeError("must be a number of seconds above 0, e.g. 10")
    return value


def errant_add_timeout(parser, default=10.0, what="each network request"):
    """`--timeout SECONDS` for every tool that talks to the network."""
    return parser.add_argument("--timeout", type=errant_positive_seconds, default=default, metavar="SECONDS",
                               help="give up on %s after SECONDS (default %g)" % (what, default))


def errant_add_fail_on(parser, default, aliases=None, what="a finding", extra=""):
    """The one `--fail-on` flag: high|medium|low|never. `aliases` maps a legacy value onto one of them
    (accepted, documented in --help, same exit code as before). Read it with errant_fail_on(args.fail_on, aliases)."""
    aliases = dict(aliases or {})
    note = ""
    if aliases:
        note = " Also accepted: %s." % ", ".join("%s (= %s)" % (k, v) for k, v in sorted(aliases.items()))
    return parser.add_argument(
        "--fail-on", choices=list(ERRANT_FAIL_ON) + sorted(aliases), default=default,
        metavar="{%s}" % ",".join(ERRANT_FAIL_ON),
        help="exit 1 when %s is at or above this severity; never = always exit 0 for findings "
             "(default %s).%s%s" % (what, default, note, (" " + extra) if extra else ""))


def errant_fail_on(value, aliases=None):
    """Map an accepted alias onto high|medium|low|never."""
    return (aliases or {}).get(value, value)


def errant_severity_reaches(severity, fail_on):
    """True when `severity` (high|medium|low, any case) is at or above the canonical `fail_on` threshold."""
    if fail_on == "never":
        return False
    order = {"low": 1, "medium": 2, "high": 3}
    return order.get(str(severity).lower(), 0) >= order[fail_on]


class ErrantFormatter(_ec_argparse.RawDescriptionHelpFormatter):
    """Help at most 80 columns wide, whatever the terminal says; description and epilog are wrapped per
    paragraph (a paragraph with an indented line, such as `Examples:` or `Exit codes:` blocks, is kept as written); a long {a,b,c} choice list is
    shown as the option's name in the usage and spelled out in its help text."""

    def __init__(self, prog, indent_increment=2, max_help_position=24, width=None):
        if width is None:
            width = min(_ec_shutil.get_terminal_size().columns, ERRANT_HELP_COLUMNS) - 2
        super().__init__(prog, indent_increment, max_help_position, width)

    def _fill_text(self, text, width, indent):
        out = []
        for para in _ec_re.split(r"\n\s*\n", text.strip("\n")):
            lines = para.split("\n")
            if lines[0][:1] in (" ", "\t", "$") or any(ln[:1] in (" ", "\t") for ln in lines[1:]):
                out.append("\n".join(indent + ln if ln.strip() else ln for ln in lines))
            else:
                out.append(_ec_textwrap.fill(" ".join(p.strip() for p in lines), max(width, 20), initial_indent=indent,
                                             subsequent_indent=indent, break_long_words=False, break_on_hyphens=False))
        return "\n\n".join(out)

    @staticmethod
    def _long_choices(action):
        return (action.metavar is None and action.choices is not None
                and len(",".join(str(c) for c in action.choices)) > 24)

    def _metavar_formatter(self, action, default_metavar):
        if self._long_choices(action):
            name = action.dest.upper() if action.option_strings else action.dest
            return lambda tuple_size: (name,) * tuple_size
        return super()._metavar_formatter(action, default_metavar)

    def _get_help_string(self, action):
        text = action.help or ""
        if self._long_choices(action):
            text += " (one of: %s)" % ", ".join(str(c) for c in action.choices)
        return text


class ErrantParser(_ec_argparse.ArgumentParser):
    """argparse with the Errant standard behaviour: no abbreviations, did-you-mean for flags and choices,
    help on stderr and exit 2 when nothing (or a required argument) is given, errors in the one style
    `<command>: error: <what> (<what to do>)`, exit code 2 for every usage error."""

    def __init__(self, *args, **kwargs):
        # no allow_abbrev=False: before Python 3.8 it also refuses `-n5` and `-vq`; _ec_check_flags rejects abbreviations itself
        kwargs.setdefault("formatter_class", ErrantFormatter)
        self._ec_help_on_empty = kwargs.pop("help_on_empty", True)
        super().__init__(*args, **kwargs)

    # -- helpers -------------------------------------------------------------------------------------------
    def _ec_flags(self):
        return sorted(f for a in self._actions if a.help != _ec_argparse.SUPPRESS for f in a.option_strings if f.startswith("--"))

    def _ec_known(self):
        return {f for a in self._actions for f in a.option_strings}

    def _ec_hint(self):
        return "run `%s --help`" % self.prog

    def fail(self, what, todo=None):
        """Usage error from tool code: `<command>: error: <what> (<todo>)`, exit 2."""
        errant_error(self.prog, what, todo or self._ec_hint())
        _ec_sys.exit(2)

    def _ec_check_flags(self, args):
        """Unknown flags are reported first (before a missing required argument hides them)."""
        known = self._ec_known()
        for tok in args:
            if tok == "--":
                return
            if not tok.startswith("-") or tok == "-" or _ec_re.match(r"^-\d", tok):
                continue
            name = tok.split("=", 1)[0] if tok.startswith("--") else tok[:2]
            if name in known:
                continue
            near = [f for f in self._ec_flags() if name.startswith("--") and f.startswith(name)][:3]  # an abbreviation
            near = near or _ec_difflib.get_close_matches(name, self._ec_flags(), n=2, cutoff=0.6)
            todo = ("did you mean %s? run `%s --help` for all options" % (" or ".join(near), self.prog)
                    if near else self._ec_hint() + " for the options")
            self.fail("unknown option %s" % name, todo)

    # -- argparse hooks ------------------------------------------------------------------------------------
    def parse_known_args(self, args=None, namespace=None):
        argv = list(_ec_sys.argv[1:] if args is None else args)
        if not argv and self._ec_help_on_empty and self.prefix_chars:
            self.print_help(_ec_sys.stderr)
            _ec_sys.exit(2)
        self._ec_check_flags(argv)
        return super().parse_known_args(argv, namespace)

    def error(self, message):
        m = _ec_re.match(r"the following arguments are required: (.*)$", message)
        if m:
            self.print_help(_ec_sys.stderr)
            print(file=_ec_sys.stderr)
            self.fail("missing required argument: %s" % m.group(1), "see the usage above")
        m = _ec_re.match(r"unrecognized arguments: (.*)$", message)
        if m:
            self.fail("unexpected argument %s" % m.group(1).split()[0], self._ec_hint())
        m = _ec_re.match(r"argument (.+?): invalid choice: '?(.*?)'? \(choose from (.*)\)$", message)
        if m:
            names, bad, shown = m.groups()
            choices = [c.strip().strip("'") for c in shown.split(", ")]
            near = _ec_difflib.get_close_matches(bad, choices, n=2, cutoff=0.5)
            near = near or [c for c in choices if c.lower() == bad.lower()]
            lead = "did you mean %s? " % " or ".join("'%s'" % n for n in near) if near else ""
            self.fail("invalid value '%s' for %s" % (bad, names.split("/")[0]),
                      "%schoose from %s" % (lead, ", ".join(choices)))
        m = _ec_re.match(r"argument (.+?): expected (one argument|at least one argument|\d+ arguments?)$", message)
        if m:
            self.fail("%s needs a value" % m.group(1).split("/")[0], "for example `%s %s VALUE`; %s"
                      % (self.prog, m.group(1).split("/")[0], self._ec_hint()))
        m = _ec_re.match(r"argument (.+?): invalid (int|float|\w+) value: '?(.*?)'?$", message)
        if m:
            kind = {"int": "a whole number", "float": "a number"}.get(m.group(2), "a " + m.group(2))
            self.fail("invalid value '%s' for %s" % (m.group(3), m.group(1).split("/")[0]), "expected " + kind)
        m = _ec_re.match(r"argument (.+?): (.*)$", message)
        if m:
            self.fail("%s: %s" % (m.group(1).split("/")[0], m.group(2)), self._ec_hint())
        self.fail(message, self._ec_hint())
# END errant_cli


def main(argv=None):
    """Entry point. Any unexpected exception is a runtime error (exit 3), never a bare traceback exit 1."""
    try:
        errant_selftest()
        return _main(argv)
    except Exception as exc:  # SystemExit (argparse usage errors, exit 2) is not an Exception
        return errant_unexpected("http-header-auditor", exc)


def _main(argv=None):
    ap = build_parser()
    args = ap.parse_args(argv)

    results = [audit_url(u, timeout=args.timeout) for u in args.urls]

    # --fail-on-any-missing is "--fail-on high" whatever --fail-on says (it did the same as "missing")
    level = "high" if args.fail_on_any_missing else errant_fail_on(args.fail_on, FAIL_ON_ALIASES)
    failed = errored = False
    for r in results:
        if "error" in r:
            errored = True
        for c in r.get("checks", []):
            if errant_severity_reaches(STATUS_SEVERITY.get(c["status"], ""), level):
                failed = True
            if args.fail_on_missing_hsts and c["header"] == "Strict-Transport-Security" and c["status"] == "MISSING":
                failed = True
        if args.fail_on_grade and "grade" in r and GRADE_ORDER.index(r["grade"]) > GRADE_ORDER.index(args.fail_on_grade):
            failed = True
    code = 1 if failed else (2 if errored else 0)
    if args.quiet:
        pass
    elif args.json:
        print(json.dumps({"schema_version": 1, "tool": "http-header-auditor", "version": __version__,
                          "exit_code": code, "results": results}, indent=2))
    else:
        print_report(results)
    if code == 2 and errored:
        errant_legacy_exit(2, "unreachable target")
    return code


if __name__ == "__main__":
    sys.exit(main())
