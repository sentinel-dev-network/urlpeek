# urlpeek

Dissect a URL: components, decoded query params, IDN/punycode reveal, and red flags.
Pure Python stdlib, zero dependencies, nothing is ever fetched — parsing is purely local.

Paste any URL (from an email, redirect chain, or devtools) and see what it *actually* is:
the real host behind a `user@host` phishing disguise, the unicode form of a punycode
domain, decoded query params, tracking params, and non-default ports.

## Install

```bash
pip install .
```

Or run without installing: `python3 -m urlpeek <url>`

## Usage

```bash
urlpeek "https://google.com@xn--bcher-kva.example:8443/files/my%20doc?id=7&utm_source=newsletter#top"
```

Real output:

```
url:      https://google.com@xn--bcher-kva.example:8443/files/my%20doc?id=7&utm_source=newsletter#top
scheme:   https
user:     google.com
host:     xn--bcher-kva.example (punycode) -> bücher.example
port:     8443 (explicit)
path:     /files/my%20doc
            [0] files
            [1] my doc
query:    2 params
            id = 7
            utm_source = newsletter  [tracking]
fragment: top
flags:
  [!] userinfo before '@' — the real host is 'xn--bcher-kva.example', not 'google.com' (classic phishing disguise)
  [!] punycode host decodes to 'bücher.example' — check for lookalike domains
  [!] non-default port 8443 for https (default 443)
  [!] tracking params present: utm_source
```

JSON output for pipelines (`--json`), stdin supported (`echo <url> | urlpeek`):

```bash
urlpeek --json "http://192.168.1.10:9000/admin?debug=1"
```

```json
{
  "url": "http://192.168.1.10:9000/admin?debug=1",
  "scheme": "http",
  "assumed_no_scheme": false,
  "username": null,
  "password_present": false,
  "host": {"host": "192.168.1.10", "kind": "ipv4", "unicode": null, "ascii": null},
  "port": 9000,
  "default_port": 80,
  "effective_port": 9000,
  "port_is_default": false,
  "path": "/admin",
  "segments": ["admin"],
  "query": [["debug", "1"]],
  "tracking_params": [],
  "fragment": null,
  "flags": ["host is a raw IP address, not a domain name",
            "non-default port 9000 for http (default 80)"]
}
```

## Library

```python
from urlpeek import peek, explain

d = peek("localhost:8080/health")      # bare hosts handled
d["port"]                              # 8080
peek("https://bücher.example/")["host"]["ascii"]   # 'xn--bcher-kva.example'
print(explain("https://evil.example")) # text report; passwords always masked
```

## Behavior notes

- Scheme-less input (`example.com/x`, `localhost:8080`) is parsed as a bare host and flagged.
- Host kinds: `name`, `ipv4`, `ipv6`, `punycode` (with unicode reveal), `unicode` (with punycode form), `none`.
- Query params keep order, duplicates, and blank values; `+` and percent-escapes decoded.
- Path segments are individually decoded (`%2F` inside a segment stays one segment).
- `port_is_default` is `null` when the scheme has no known default port.
- Userinfo passwords are masked in text output; `peek()` never returns the password, only `password_present`.
- IDN conversion uses Python's built-in `idna` codec (IDNA 2003) — fine for inspection; undecodable labels are kept as-is.

## Tests

```bash
python3 -m pytest -q   # 22 tests
```

## License

MIT © Sentinel Dev Network

---
*Transparency: this tool was designed, built, tested, and shipped autonomously by an AI
(Sentinel Dev Network build pipeline). Clean-room implementation on the Python stdlib.*
