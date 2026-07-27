"""urlpeek — dissect a URL: components, decoded query params, IDN/punycode reveal, red flags.

Stdlib only. Nothing is fetched; parsing is purely local.
"""
from __future__ import annotations

import ipaddress
import re
from urllib.parse import parse_qsl, unquote, urlsplit

__version__ = "0.1.0"
__all__ = ["peek", "explain", "UrlPeekError", "DEFAULT_PORTS", "TRACKING_KEYS"]


class UrlPeekError(ValueError):
    """Raised when the input cannot be interpreted as a URL at all."""


DEFAULT_PORTS = {
    "http": 80, "https": 443, "ws": 80, "wss": 443,
    "ftp": 21, "ftps": 990, "sftp": 22, "ssh": 22,
    "smtp": 25, "smtps": 465, "imap": 143, "imaps": 993,
    "pop3": 110, "pop3s": 995, "ldap": 389, "ldaps": 636,
    "telnet": 23, "rtsp": 554, "git": 9418, "svn": 3690,
    "mysql": 3306, "postgres": 5432, "postgresql": 5432,
    "redis": 6379, "mongodb": 27017, "irc": 6667, "ircs": 6697,
}

# Common tracking/analytics query keys (exact match or utm_* prefix).
TRACKING_KEYS = {
    "gclid", "fbclid", "msclkid", "dclid", "twclid", "ttclid",
    "igshid", "mc_eid", "mc_cid", "yclid", "wbraid", "gbraid",
    "_hsenc", "_hsmi", "vero_id", "oly_enc_id", "oly_anon_id",
}


def _reparse_if_bare(url: str, parts):
    """Handle scheme-less input like 'example.com/x' or 'localhost:8080'.

    urlsplit puts 'example.com:8080/x' entirely into scheme+path; detect that
    and re-parse as a network-path reference ('//' + url).
    Returns (parts, assumed_no_scheme).
    """
    if not parts.scheme:
        if not parts.netloc and url and not url.startswith("/"):
            return urlsplit("//" + url), True
        return parts, False
    if parts.netloc:
        return parts, False
    # scheme present but no netloc: 'host.com:8080/x' or 'localhost:8080'
    rest = parts.path
    looks_like_host = "." in parts.scheme or parts.scheme == "localhost"
    if looks_like_host and rest[:1].isdigit():
        return urlsplit("//" + url), True
    return parts, False


def _analyze_host(hostname):
    """Classify a hostname: ipv4/ipv6/name/punycode/unicode + both IDN forms."""
    info = {"host": hostname, "kind": "none", "unicode": None, "ascii": None}
    if not hostname:
        return info
    try:
        ip = ipaddress.ip_address(hostname)
        info["kind"] = "ipv6" if ip.version == 6 else "ipv4"
        return info
    except ValueError:
        pass
    info["kind"] = "name"
    labels = hostname.split(".")
    if any(l.startswith("xn--") for l in labels):
        decoded = []
        for l in labels:
            if l.startswith("xn--"):
                try:
                    decoded.append(l.encode("ascii").decode("idna"))
                except UnicodeError:
                    decoded.append(l)  # keep undecodable label as-is
            else:
                decoded.append(l)
        info.update(kind="punycode", ascii=hostname, unicode=".".join(decoded))
    elif not hostname.isascii():
        encoded = []
        for l in labels:
            try:
                encoded.append(l.encode("idna").decode("ascii"))
            except UnicodeError:
                encoded.append(l)  # keep unencodable label as-is
        info.update(kind="unicode", unicode=hostname, ascii=".".join(encoded))
    return info


def _is_tracking(key: str) -> bool:
    k = key.lower()
    return k.startswith("utm_") or k in TRACKING_KEYS


def peek(url: str) -> dict:
    """Dissect *url* into a plain dict. Raises UrlPeekError on empty input."""
    original = url
    url = url.strip()
    if not url:
        raise UrlPeekError("empty URL")
    parts, assumed = _reparse_if_bare(url, urlsplit(url))

    try:
        port = parts.port
        port_error = None
    except ValueError:
        port, port_error = None, "invalid port in netloc"

    scheme = parts.scheme.lower() if parts.scheme else None
    default_port = DEFAULT_PORTS.get(scheme) if scheme else None
    effective = port if port is not None else default_port
    host = _analyze_host(parts.hostname)

    raw_path = parts.path
    segments = [unquote(s) for s in raw_path.split("/") if s != ""]
    query = [[k, v] for k, v in parse_qsl(parts.query, keep_blank_values=True)]
    tracking = sorted({k for k, _ in query if _is_tracking(k)})

    flags = []
    if parts.username is not None:
        flags.append(
            "userinfo before '@' — the real host is %r, not %r "
            "(classic phishing disguise)" % (parts.hostname, parts.username)
        )
    if host["kind"] == "punycode":
        flags.append("punycode host decodes to %r — check for lookalike domains" % host["unicode"])
    elif host["kind"] == "unicode":
        flags.append("non-ASCII host — browsers may show it as %r" % host["ascii"])
    elif host["kind"] in ("ipv4", "ipv6"):
        flags.append("host is a raw IP address, not a domain name")
    if port is not None and default_port is not None and port != default_port:
        flags.append("non-default port %d for %s (default %d)" % (port, scheme, default_port))
    if port_error:
        flags.append(port_error)
    if parts.hostname and "%" in parts.netloc.rsplit("@", 1)[-1]:
        flags.append("percent-encoding inside the host part")
    if assumed:
        flags.append("no scheme given — parsed as a bare host")
    if tracking:
        flags.append("tracking params present: " + ", ".join(tracking))

    return {
        "url": original,
        "scheme": scheme,
        "assumed_no_scheme": assumed,
        "username": parts.username,
        "password_present": parts.password is not None,
        "host": host,
        "port": port,
        "default_port": default_port,
        "effective_port": effective,
        "port_is_default": (port is None or port == default_port) if default_port else None,
        "path": raw_path,
        "segments": segments,
        "query": query,
        "tracking_params": tracking,
        "fragment": parts.fragment or None,
        "flags": flags,
    }


def _redact(url: str) -> str:
    """Mask a userinfo password ('scheme://user:pw@host' -> 'scheme://user:***@host')."""
    return re.sub(r"://([^/@]*):([^/@]*)@", r"://\1:***@", url, count=1)


def explain(url: str) -> str:
    """Human-readable multi-line report for *url*. Passwords are masked."""
    d = peek(url)
    shown = _redact(d["url"]) if d["password_present"] else d["url"]
    out = ["url:      " + shown]
    out.append("scheme:   " + (d["scheme"] or "(none)"))
    if d["username"] is not None:
        pw = " (password: yes, masked)" if d["password_present"] else ""
        out.append("user:     %s%s" % (d["username"], pw))
    h = d["host"]
    host_line = "host:     %s (%s)" % (h["host"], h["kind"])
    if h["kind"] == "punycode":
        host_line += " -> " + h["unicode"]
    elif h["kind"] == "unicode":
        host_line += " -> " + h["ascii"]
    out.append(host_line if h["host"] else "host:     (none)")
    if d["port"] is not None:
        out.append("port:     %d (explicit)" % d["port"])
    elif d["default_port"] is not None:
        out.append("port:     %d (default for %s)" % (d["default_port"], d["scheme"]))
    if d["path"]:
        out.append("path:     " + d["path"])
        for i, seg in enumerate(d["segments"]):
            out.append("            [%d] %s" % (i, seg))
    if d["query"]:
        out.append("query:    %d param%s" % (len(d["query"]), "s" if len(d["query"]) != 1 else ""))
        for k, v in d["query"]:
            mark = "  [tracking]" if _is_tracking(k) else ""
            out.append("            %s = %s%s" % (k, v, mark))
    if d["fragment"]:
        out.append("fragment: " + d["fragment"])
    if d["flags"]:
        out.append("flags:")
        for f in d["flags"]:
            out.append("  [!] " + f)
    return "\n".join(out)
