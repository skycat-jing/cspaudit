# cspaudit

Static review of `Content-Security-Policy` headers. Point it at a saved HTTP
header dump, an HTML page with a `<meta http-equiv>` policy, an nginx
`add_header` line or a bare policy string, and it lists the directives that
weaken the policy and the ones that are missing.

No network access, standard library only.

## What it looks for

| Rule id | Severity | Meaning |
| --- | --- | --- |
| `missing-policy` | high | No CSP header was found in the input. |
| `unsafe-inline-script` | high | `script-src` (or `default-src`) allows `'unsafe-inline'`. |
| `unsafe-eval` | high | `script-src` allows `'unsafe-eval'`. |
| `wildcard-source` | high | A directive lists `*`. |
| `nonce-too-short` | high | A `'nonce-...'` value is shorter than 16 characters. |
| `report-only-only` | medium | Only `Content-Security-Policy-Report-Only` is present, so nothing is blocked. |
| `missing-default-src` | medium | No `default-src`, so every unset fetch directive allows any source. |
| `missing-object-src` | medium | `object-src` is not `'none'` and `default-src` does not cover it. |
| `missing-base-uri` | medium | `base-uri` is not set. |
| `unsafe-inline-style` | medium | `style-src` allows `'unsafe-inline'`. |
| `data-script` | medium | `script-src` / `default-src` / `object-src` allows `data:` or `blob:`. |
| `http-source` | medium | A directive allows a plain `http://` source. |
| `nonce-or-hash-missing` | medium | A script directive uses `'unsafe-inline'` or `*` with no nonce or hash. |
| `unsafe-hashes` | medium | A directive allows `'unsafe-hashes'`. |
| `strict-dynamic-without-nonce` | medium | `'strict-dynamic'` is used without a nonce or hash. |
| `missing-form-action` | low | `form-action` is not set. |
| `missing-frame-ancestors` | low | `frame-ancestors` is not set (clickjacking). |
| `duplicate-directive` | low | The same directive appears twice; browsers keep only the first. |
| `unknown-directive` | low | A directive name is not in the CSP grammar (likely a typo). |
| `allowlist-scheme-only` | low | A directive allows a bare scheme such as `https:`. |
| `report-uri-deprecated` | low | `report-uri` is deprecated in CSP Level 3; `report-to` replaces it. |

Directive names are compared case-insensitively. `script-src-elem`,
`style-src-elem`, `default-src` are treated as the script/style fallback chain
in that order.

## Install

```console
$ pip install .
```

or run it straight from the source tree:

```console
$ PYTHONPATH=src python3 -m cspaudit --help
```

## Usage

```console
$ cspaudit headers.txt             # saved response headers
$ cspaudit page.html               # <meta http-equiv="Content-Security-Policy">
$ cspaudit nginx.conf              # add_header Content-Security-Policy "..."
$ cspaudit policy.txt              # one bare policy per line
$ curl -sI https://example.com | cspaudit -
$ cspaudit headers.txt --format json
$ cspaudit headers.txt --fail-on medium
```

Options:

- `--format text|json` — default `text`.
- `--fail-on low|medium|high|never` — lowest severity that makes the exit code 1.
  Default `high`.
- `--list-rules` — print every rule id with its severity and exit.

Exit codes: `0` clean or below threshold, `1` a finding at or above the
threshold, `2` cannot read the file.

Input it understands:

- `Content-Security-Policy: ...` and `Content-Security-Policy-Report-Only: ...`
  header lines (case-insensitive), one per line.
- `<meta http-equiv="Content-Security-Policy" content="...">`, with HTML
  entities decoded.
- nginx `add_header Content-Security-Policy "..."` lines.
- A plain file with one policy per line when no header line is present.

## Example

`examples/headers.txt`:

```
HTTP/1.1 200 OK
Content-Type: text/html; charset=utf-8
Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.example.com; style-src 'self' 'unsafe-inline'; img-src * data:; connect-src 'self' https:; object-src 'self'
X-Frame-Options: DENY
```

```console
$ PYTHONPATH=src python3 -m cspaudit examples/headers.txt --fail-on never
```

```

examples/headers.txt:3  [Content-Security-Policy]
  HIGH unsafe-inline-script (script-src)
       script-src allows 'unsafe-inline'; inline scripts run, which removes most of the XSS protection
  HIGH wildcard-source (img-src)
       img-src allows *; any host can serve this resource
  MED  missing-base-uri (base-uri)
       base-uri is not restricted; an injected <base> tag can redirect relative script URLs
  MED  nonce-or-hash-missing (script-src)
       script-src relies on host allowlists or 'unsafe-inline' with no nonce or hash
  MED  unsafe-inline-style (style-src)
       style-src allows 'unsafe-inline'; injected style attributes can leak data through CSS
  LOW  allowlist-scheme-only (connect-src)
       connect-src allows the scheme https:; that permits every host using it
  LOW  missing-form-action (form-action)
       form-action is not set; injected forms can post data anywhere
  LOW  missing-frame-ancestors (frame-ancestors)
       frame-ancestors is not set; other sites can frame this page (clickjacking)

summary: 2 high, 3 medium, 3 low in 1 policy(ies)
```

The run without `--fail-on never` exits `1` because of the two `high` findings.

`examples/page.html` carries a strict policy in a meta tag and produces no
findings:

```html
<meta http-equiv="Content-Security-Policy" content="default-src 'self'; script-src 'self' 'sha256-abc123'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'">
```

```console
$ PYTHONPATH=src python3 -m cspaudit examples/page.html
cspaudit: no findings in 1 policy(ies) from examples/page.html
```

`examples/report_only.txt` is a policy sent only as
`Content-Security-Policy-Report-Only`:

```

examples/report_only.txt:1  [Content-Security-Policy-Report-Only]
  MED  report-only-only
       Content-Security-Policy-Report-Only does not block anything; browsers only report what would have been blocked

summary: 0 high, 1 medium, 0 low in 1 policy(ies)
```

JSON output:

```json
{
  "origin": "examples/headers.txt",
  "policies": 1,
  "summary": {
    "high": 2,
    "medium": 3,
    "low": 3
  },
  "findings": [
    {
      "rule": "unsafe-inline-script",
      "severity": "high",
      "message": "script-src allows 'unsafe-inline'; inline scripts run, which removes most of the XSS protection",
      "source": "examples/headers.txt",
      "line": 3,
      "directive": "script-src",
      "header": "Content-Security-Policy"
    }
  ]
}
```

## In CI

```yaml
- name: Review security headers
  run: |
    pip install .
    curl -sI https://example.com > headers.txt
    cspaudit headers.txt --fail-on high
```

## What it does not do

- It does not fetch the site. You pass it the headers you captured.
- It does not check other security headers (`X-Content-Type-Options`,
  `Referrer-Policy`, COOP/COEP) or report the absence of HSTS.
- It does not verify hashes or nonces against the page, and it does not know
  which sources your application actually uses. A finding is a policy review,
  not proof of an exploit.
- It does not resolve `frame-ancestors` from `X-Frame-Options`.

## Layout

```
src/cspaudit/
  parser.py   header, meta tag, nginx and bare-line extraction; directive parsing
  rules.py    the checks and their severities
  report.py   text and JSON rendering
  cli.py      argument parsing
tests/
  test_parser.py  test_rules.py  test_cli.py
```

## Development

```console
$ PYTHONPATH=src python3 -m unittest discover -s tests
```

## License

MIT. See `LICENSE`.
