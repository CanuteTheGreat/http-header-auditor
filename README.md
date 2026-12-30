# http-header-auditor

A stdlib-only, zero-dependency live HTTP security header scanner. No API
keys, no browser, no third-party services -- just Python 3's `urllib`.

## What it checks

- **Strict-Transport-Security (HSTS)**: present? `includeSubDomains`? long enough `max-age`?
  Eligible for the browser preload list (1 year + `includeSubDomains` + `preload`)?
- **X-Content-Type-Options**: `nosniff` present?
- **X-Frame-Options / CSP `frame-ancestors`**: clickjacking protection? (only `DENY`/`SAMEORIGIN`
  count, browsers ignore other values; `frame-ancestors *` protects nothing)
- **Content-Security-Policy**: present? overly permissive for scripts (`unsafe-inline` without a
  nonce/hash, `unsafe-eval`, wildcard `default-src`/`script-src`)? `unsafe-inline` for styles only
  is not a script hole and isn't penalised
- **Referrer-Policy**: present, a value browsers understand, and not `unsafe-url`/`no-referrer-when-downgrade`?
- **Permissions-Policy**: present?
- **Server / X-Powered-By**: leaking stack/version info?
- **Set-Cookie**: `Secure` / `HttpOnly` / `SameSite` on every cookie (each `Set-Cookie`
  header separately), `SameSite=None` without `Secure`, the `__Host-` (Secure, `Path=/`,
  no `Domain`) and `__Secure-` prefix rules, and session-looking cookies readable by scripts
- **CORS**: the request carries a foreign `Origin`; an `Access-Control-Allow-Origin` that echoes
  it (FAIL with `Allow-Credentials: true`), or `*` (info)
- **Cross-Origin-Opener / Embedder / Resource-Policy** (reported)
- **Subresource Integrity**: cross-origin `<script src>` and stylesheets in the page need
  `integrity=` hashes (and must not load over plain HTTP)
- **Redirects**: does plain `http://` redirect to HTTPS, and does the first hop go to
  `https://` on the *same* host (so the browser can pick up HSTS) before any cross-host
  redirect? (For an `https://` URL on the default port the `http://` twin is checked; if
  nothing listens on plain HTTP at all, that's reported as info.)

Every URL gets a **score and grade (A+ to F)** in the style of the Mozilla HTTP
Observatory: start at 100, subtract penalties (no CSP -25, no HSTS -20, no clickjacking
protection -20, no HTTP->HTTPS redirect -20, cookies without `Secure` -20, credentialed
CORS for any origin -50, scripts over plain HTTP -50, ...), and add bonuses (preload-eligible
HSTS, a CSP without `unsafe-*` (+5, +10 with `default-src 'none'`), `frame-ancestors`, strict
Referrer-Policy, SameSite on every cookie, SRI everywhere) only once the score is 90 or more.
Cookies count their worst single problem, as in the Observatory (a session cookie without
`HttpOnly` -30, without `Secure` -40, or -10/-5 when HSTS already keeps cookies off plain HTTP).
The numbers follow the Observatory's published table (`tests/test_accuracy.py` checks 18 header
profiles against it) with two deliberate differences: preload *eligibility* earns the HSTS bonus
(the tool can't see the browser preload list) and `max-age=0` counts as no HSTS (-20, it switches
HSTS off) rather than "under six months" (-10).

## Install

```sh
pipx install http-header-auditor                                                              # from PyPI; puts `http-header-auditor` on PATH
pipx install git+https://git.canutethegreat.com/CanuteTheGreat/http-header-auditor.git        # or straight from the source: the latest release branch
pipx install git+https://git.canutethegreat.com/CanuteTheGreat/http-header-auditor.git@v2.1.0  # a pinned release
brew install canutethegreat/errant-tools/http-header-auditor   # after: brew tap canutethegreat/errant-tools https://git.canutethegreat.com/CanuteTheGreat/homebrew-errant-tools
scoop install errant-tools/http-header-auditor                 # after: scoop bucket add errant-tools https://git.canutethegreat.com/CanuteTheGreat/scoop-errant-tools
```

Or download the single file (stdlib-only Python 3.8+) and run it directly:
`curl -fsSLO https://errant.solutions/downloads/http-header-auditor.py && python3 http-header-auditor.py --help`.
Every [release](https://git.canutethegreat.com/CanuteTheGreat/http-header-auditor/releases) has a changelog, the wheel, the sdist and a `SHA256SUMS` file.
The checksums are signed (`SHA256SUMS.asc`). Verify: `gpg --verify SHA256SUMS.asc SHA256SUMS` (key: https://errant.solutions/signing-key.asc, fingerprint `5439 3549 39B9 C055 2A68  E9BB E323 A6A3 AC0A 6506`, also in `keys/release-signing.asc`).

## Usage

```
http-header-auditor https://example.com [https://another.com ...]
http-header-auditor https://example.com --json
http-header-auditor https://example.com --fail-on medium      # exit 1 on WEAK too
http-header-auditor https://example.com --fail-on-grade B     # exit 1 if the grade is below B
http-header-auditor https://example.com --fail-on never       # report only
http-header-auditor https://example.com --timeout 5           # give up on a request after 5 seconds
```

Exit codes (the shared Errant Solutions CLI contract, see [docs/CLI-CONTRACT.md](docs/CLI-CONTRACT.md)):

| Code | Meaning |
|---|---|
| 0 | no check at or above `--fail-on` (default `high`: MISSING or FAIL) and the grade meets `--fail-on-grade` |
| 1 | otherwise |
| 2 | bad usage; also (legacy, kept so existing scripts keep working) a target couldn't be fetched at all (connection or certificate error) and nothing else failed |
| 3 | unexpected runtime error (message on stderr) |

The legacy code 2 for an unreachable target prints one stderr line, `exit 2 (legacy: unreachable target)`.
Legacy codes are removed in the next major version, not before 2027-07-01 (the standard code for an
unreachable target is 3).

`--fail-on LEVEL` takes `high`, `medium`, `low` or `never`. A MISSING or FAIL check is high, a WEAK check is
medium, OK and INFO are no finding (nothing is rated low, so `low` fails on the same checks as `medium`).
The default is `high`. The old values still work with the same exit code: `missing` = `high`, `weak` = `medium`.

| `--fail-on` | exit 1 on |
|---|---|
| `high` (default; old `missing`) | a MISSING or FAIL check |
| `medium` (old `weak`) | also a WEAK check |
| `low` | same as `medium` |
| `never` | no check |

`--json` prints one object with `schema_version` (currently 1), `tool`, `version`, `exit_code` and `results` (one entry per URL;
2.0.0 changed this from a bare top-level list, which is now the `results` value). Its JSON Schema is
[schema/http-header-auditor.schema.json](schema/http-header-auditor.schema.json). `--quiet` (`-q`) prints nothing on stdout, so the exit
code is the whole answer; errors always go to stderr.

`--fail-on-missing-hsts` still works (exit 1 on missing HSTS even with `--fail-on never`);
`--fail-on-any-missing` is the same as `--fail-on high`, even if `--fail-on never` is also given. Both are hidden
from the option list of the help text and documented in its `Failing` block. `--timeout SECONDS` is the time one request may take
(default 10). Python 3.8+. 1.x users note: the tool used to exit 0 by
default; it now fails on MISSING/FAIL checks like the other tools.

## Why this exists

Part of the [Errant Solutions](https://errant.solutions) toolbox: small,
free, stdlib-only auditing tools built from spare capacity. Pay what you
want if it's useful: see errant.solutions for the link.

## License

MIT — see LICENSE. Do whatever you want with it.
