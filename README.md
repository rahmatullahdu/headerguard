# headerguard

[![tests](https://github.com/rahmatullahdu/headerguard/actions/workflows/tests.yml/badge.svg)](https://github.com/rahmatullahdu/headerguard/actions/workflows/tests.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-3776AB)
![License](https://img.shields.io/badge/license-MIT-green)

Grade a website's **HTTP security headers** from the command line, and get a concrete fix for every
problem it finds. Pure Python, no dependencies.

```text
$ headerguard http://staging.example.test
http://staging.example.test
HTTP 200   Grade D   Score 40/100

  ✘ Strict-Transport-Security   0/25  Site is served over plain HTTP, so HSTS cannot apply.
                                       → Serve the site over HTTPS and redirect HTTP to HTTPS.
  ! Content-Security-Policy    10/25  Policy is weak: 'unsafe-inline' scripts allowed.
                                       → Restrict script sources; prefer nonces or hashes over 'unsafe-inline'.
  ✔ Clickjacking protection    15/15  X-Frame-Options DENY.
  ✔ X-Content-Type-Options     10/10  nosniff is set.
  ! Referrer-Policy             5/10  Header is missing (browsers default to strict-origin-when-cross-origin).
                                       → Add: Referrer-Policy: strict-origin-when-cross-origin
  ! Permissions-Policy          0/10  Header is missing.
                                       → Add: Permissions-Policy: camera=(), microphone=(), geolocation=()
  ! Information disclosure      0/5   Reveals software versions: Server: Apache/2.4.41 (Ubuntu); x-powered-by: PHP/8.1.
                                       → Remove version details from Server and X-Powered-By headers.
```

## Install

```bash
pip install git+https://github.com/rahmatullahdu/headerguard
```

Or run it from a clone without installing:

```bash
python -m headerguard example.com
```

## Usage

```bash
headerguard example.com                      # https:// is assumed
headerguard site-a.com site-b.com            # several sites at once
headerguard example.com --json               # machine-readable output
headerguard example.com --min-grade B        # exit 1 if the grade is below B
```

| Option | Meaning |
| --- | --- |
| `--json` | Print the full report as JSON. |
| `--min-grade A..F` | Exit with code 1 if any site grades below this. Handy in CI. |
| `--timeout SECONDS` | Request timeout, default 10. |
| `--no-color` | Plain output. `NO_COLOR` is also respected. |

Exit codes: `0` all good, `1` a site is below `--min-grade`, `2` a site could not be fetched.

## What it checks

| Check | Points | Passes when |
| --- | ---: | --- |
| Strict-Transport-Security | 25 | The site is on HTTPS and `max-age` is at least six months. |
| Content-Security-Policy | 25 | A policy is enforced and scripts are not allowed from anywhere, inline (without a nonce or hash) or via `eval`. |
| Clickjacking protection | 15 | CSP `frame-ancestors` or `X-Frame-Options: DENY/SAMEORIGIN` is set. |
| X-Content-Type-Options | 10 | The value is `nosniff`. |
| Referrer-Policy | 10 | `no-referrer`, `same-origin`, `strict-origin` or `strict-origin-when-cross-origin`. |
| Permissions-Policy | 10 | The header is present. |
| Information disclosure | 5 | `Server` and `X-Powered-By` do not reveal software versions. |

Grades: **A** ≥ 90, **B** ≥ 75, **C** ≥ 60, **D** ≥ 40, otherwise **F**.

## Use it in CI

```yaml
- run: pip install git+https://github.com/rahmatullahdu/headerguard
- run: headerguard https://your-site.example --min-grade B
```

## Development

```bash
pip install -e ".[test]"
pytest
```

The tests spin up a local HTTP server, so they need no internet access.

## Scope and responsible use

headerguard sends one ordinary `GET` request per site, like a browser would. Header checks are one
layer of defense, not a full security audit. Only scan sites you own or are allowed to test.

## License

[MIT](LICENSE)
