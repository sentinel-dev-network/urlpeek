import json

import pytest

from urlpeek import UrlPeekError, peek, explain
from urlpeek.cli import main


def test_basic_https():
    d = peek("https://example.com/a/b?q=1#top")
    assert d["scheme"] == "https"
    assert d["host"]["host"] == "example.com"
    assert d["host"]["kind"] == "name"
    assert d["port"] is None
    assert d["default_port"] == 443
    assert d["effective_port"] == 443
    assert d["port_is_default"] is True
    assert d["path"] == "/a/b"
    assert d["segments"] == ["a", "b"]
    assert d["query"] == [["q", "1"]]
    assert d["fragment"] == "top"


def test_query_decoding_order_duplicates_blanks():
    d = peek("https://x.com/?a=hello+world&a=%C3%A9&empty=&b=2")
    assert d["query"] == [["a", "hello world"], ["a", "é"], ["empty", ""], ["b", "2"]]


def test_explicit_nondefault_port_flagged():
    d = peek("https://example.com:8443/x")
    assert d["port"] == 8443
    assert d["port_is_default"] is False
    assert any("non-default port 8443" in f for f in d["flags"])


def test_explicit_default_port_not_flagged():
    d = peek("https://example.com:443/")
    assert d["port_is_default"] is True
    assert not any("non-default" in f for f in d["flags"])


def test_ipv6_host_with_port():
    d = peek("http://[2001:db8::1]:8080/api")
    assert d["host"]["kind"] == "ipv6"
    assert d["host"]["host"] == "2001:db8::1"
    assert d["port"] == 8080
    assert any("raw IP" in f for f in d["flags"])


def test_ipv4_host():
    d = peek("http://192.168.1.10/admin")
    assert d["host"]["kind"] == "ipv4"
    assert any("raw IP" in f for f in d["flags"])


def test_userinfo_phishing_flag():
    d = peek("https://google.com@evil.example/login")
    assert d["username"] == "google.com"
    assert d["host"]["host"] == "evil.example"
    assert any("phishing" in f for f in d["flags"])


def test_password_present_but_not_leaked_in_text():
    d = peek("ftp://bob:hunter2@files.example/")
    assert d["password_present"] is True
    assert "hunter2" not in explain("ftp://bob:hunter2@files.example/")


def test_punycode_reveal():
    d = peek("https://xn--bcher-kva.example/shop")
    assert d["host"]["kind"] == "punycode"
    assert d["host"]["unicode"] == "bücher.example"
    assert any("lookalike" in f for f in d["flags"])


def test_unicode_host_to_punycode():
    d = peek("https://bücher.example/")
    assert d["host"]["kind"] == "unicode"
    assert d["host"]["ascii"] == "xn--bcher-kva.example"


def test_bare_host_no_scheme():
    d = peek("example.com/a?b=1")
    assert d["scheme"] is None
    assert d["assumed_no_scheme"] is True
    assert d["host"]["host"] == "example.com"
    assert d["query"] == [["b", "1"]]


def test_bare_host_with_port():
    d = peek("localhost:8080/health")
    assert d["host"]["host"] == "localhost"
    assert d["port"] == 8080
    assert d["path"] == "/health"


def test_scheme_like_not_mangled():
    d = peek("mailto:someone@example.com")
    assert d["scheme"] == "mailto"
    assert d["host"]["kind"] == "none"


def test_invalid_port_graceful():
    d = peek("http://example.com:notaport/x")
    assert d["port"] is None
    assert any("invalid port" in f for f in d["flags"])


def test_encoded_path_segments_decoded():
    d = peek("https://x.com/files/my%20doc%2Fv1.txt")
    assert d["segments"] == ["files", "my doc/v1.txt"]
    assert d["path"] == "/files/my%20doc%2Fv1.txt"


def test_tracking_params_detected():
    d = peek("https://shop.example/p?id=1&utm_source=nl&utm_medium=email&fbclid=abc")
    assert d["tracking_params"] == ["fbclid", "utm_medium", "utm_source"]
    assert any("tracking params" in f for f in d["flags"])
    assert d["query"][0] == ["id", "1"]  # non-tracking untouched


def test_empty_url_raises():
    with pytest.raises(UrlPeekError):
        peek("   ")


def test_explain_readable():
    txt = explain("https://example.com:8443/a/b?q=x#frag")
    assert "scheme:   https" in txt
    assert "host:     example.com (name)" in txt
    assert "port:     8443 (explicit)" in txt
    assert "[0] a" in txt
    assert "q = x" in txt
    assert "fragment: frag" in txt


def test_cli_text(capsys):
    rc = main(["https://xn--bcher-kva.example/x?utm_source=t"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "bücher.example" in out
    assert "[tracking]" in out


def test_cli_json(capsys):
    rc = main(["--json", "https://a.com/b?c=d"])
    assert rc == 0
    d = json.loads(capsys.readouterr().out)
    assert d["scheme"] == "https"
    assert d["query"] == [["c", "d"]]


def test_cli_stdin(capsys, monkeypatch):
    import io
    monkeypatch.setattr("sys.stdin", io.StringIO("https://pipe.example/ok\n"))
    rc = main([])
    assert rc == 0
    assert "pipe.example" in capsys.readouterr().out


def test_cli_error_exit_code(capsys):
    rc = main([""])
    assert rc == 1
    assert "error" in capsys.readouterr().err
