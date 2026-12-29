# Changelog

All notable changes. Versions are git tags; each tag has a Forgejo release with checksums.

## 2.1.0 - 2026-12-29

- Command-line standard of the Errant free tools (docs/CLI-STANDARD.md): `--help` is at most 80 columns, groups the options (Target, Output, Failing, Network), shows examples and one exit-code table; no abbreviations (`--fail` is now an error, not a guess for `--fail-on`); a typo in a flag or a choice says `did you mean ...?`; every error is `http-header-auditor: error: <what> (<what to do>)` on stderr, an unexpected one exits 3 without a traceback; no arguments prints the help on stderr and exits 2.
- `--fail-on` takes `high|medium|low|never` (default `high`). The old values stay as aliases with the same exit code: `missing` = `high`, `weak` = `medium`. MISSING and FAIL checks are high, WEAK is medium (nothing is rated low, so `low` = `medium`).
- `--fail-on-any-missing` and `--fail-on-missing-hsts` still work with the same exit code; they are hidden from the option list of `--help` and documented in its text. `--fail-on-grade` is unchanged.
- `--timeout SECONDS` is a positive number (0, negative and non-numbers are usage errors); the default stays 10.
- An unreachable target still exits 2 (legacy) and now prints one stderr line, `exit 2 (legacy: unreachable target)`. Legacy codes are removed in the next major version, not before 2027-07-01.
- Download name is the command name: `http-header-auditor.py`.

## 2.0.0 - 2026-11-23

- Shared CLI contract across the Errant Solutions tools ([docs/CLI-CONTRACT.md](docs/CLI-CONTRACT.md)): exit 0 clean, 1 findings, 2 usage/input error, 3 unexpected runtime error (an uncaught exception used to be a traceback with exit 1). Exit codes this tool already documented for other cases are kept and marked legacy in the README.
- New `--quiet` / `-q`: no stdout, exit code only (errors stay on stderr).
- **Changed (breaking for `--json` consumers):** `--json` now prints one object `{"schema_version": 1, "tool", "version", "exit_code", "results": [...]}`; the previous top-level list is now the `results` value, unchanged. Major version bump for that reason.
- The JSON Schema of the `--json` output is in `schema/`; contract tests (exit codes, JSON against the schema, quiet, stderr) run on every push, and the push trigger now covers every branch.

## 1.2.1 - 2026-10-17

- Scores now match the Mozilla HTTP Observatory table (checked on 18 header profiles): a CSP with `unsafe-inline` for styles only is no longer penalised as a script hole (it cost -20 and the grade), `unsafe-eval` alone is -10, a CSP without `unsafe-*` earns the +5/+10 bonus, cookies count their worst problem (session cookie without HttpOnly -30, without Secure -40, less under HSTS) instead of a capped sum.
- Clickjacking: `X-Frame-Options` values other than DENY/SAMEORIGIN (browsers ignore them) and `frame-ancestors *` no longer count as protection.
- `Strict-Transport-Security: max-age=0` (HSTS switched off) is treated as no HSTS; an unrecognised Referrer-Policy value is flagged.
- Session-cookie detection uses name words, not substrings: `consider`/`author_pref` are no longer "session cookies", and CSRF cookies (`csrftoken`, `XSRF-TOKEN`) that frameworks need scripts to read aren't flagged.
- Tests: Observatory-table accuracy suite, mutation testing (nightly), claims ledger.

## 1.2.0 - 2026-10-16

- **Score and grade (A+ to F)** in the style of the Mozilla HTTP Observatory, with `--fail-on-grade`.
- New checks: HSTS preload-list eligibility, cookie `__Host-`/`__Secure-` prefix rules and script-readable
  session cookies, CORS (an `Access-Control-Allow-Origin` echoing any origin, with or without credentials),
  Cross-Origin-Opener/Embedder/Resource-Policy, Subresource Integrity on cross-origin scripts/stylesheets,
  Referrer-Policy strength, and the redirect chain (first hop must be HTTPS on the same host).
- **Exit codes now follow the shared convention:** `--fail-on` (default `missing`) makes MISSING/FAIL
  checks exit 1, and an unreachable target exits 2. 1.x exited 0 unless a `--fail-on-*` flag was given;
  pass `--fail-on never` for the old behaviour.
- Installable as a package: `pipx install git+https://git.canutethegreat.com/CanuteTheGreat/http-header-auditor.git`
  puts a `http-header-auditor` command on PATH (pyproject.toml, MIT license metadata).
- `--version` flag.
- Exit codes follow the shared convention: 0 = clean, 1 = findings at/above the gate, 2 = error or bad usage.
- Every tag now publishes a Forgejo release with this changelog, the wheel, the sdist and SHA256SUMS.
- CI installs the package with pip in a clean venv and checks `--version`/`--help` on every push.

## 1.1.0 - 2026-10-16

- Audit every Set-Cookie header by attribute, exact CSP wildcard parsing, quoted HSTS max-age, check the http:// twin of https URLs, unreachable targets fail --fail-on-* gates; add CI tests
- Add MIT LICENSE file

## 1.0.0 - 2026-09-17

- First public release.
