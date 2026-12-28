from socks5 import parse_endpoints


def test_parse_plain_and_socks5_urls():
    text = """
    1.2.3.4:1080
    socks5://5.6.7.8:1081
    socks5h://user:pass@proxy.example.com:1082
    1.2.3.4:1080
    """
    assert parse_endpoints(text) == [
        "1.2.3.4:1080",
        "5.6.7.8:1081",
        "proxy.example.com:1082",
    ]


def test_parse_ipv6_and_reject_invalid_ports():
    text = "[2001:db8::1]:1080\n8.8.8.8:70000\n"
    assert parse_endpoints(text) == ["[2001:db8::1]:1080"]



class FakeResponse:
    def __init__(self, status_code=200, payload=None):
        self.status_code = status_code
        self._payload = payload or {}

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")

    def json(self):
        return self._payload


class FakeSession:
    def __init__(self, outcomes):
        self.outcomes = iter(outcomes)
        self.trust_env = True
        self.proxies = {}
        self.headers = {}

    def get(self, url, **kwargs):
        outcome = next(self.outcomes)
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    def close(self):
        pass


def test_check_requires_real_https_beyond_ip_lookup(monkeypatch):
    import socks5

    session = FakeSession([
        FakeResponse(payload={"ip": "203.0.113.10"}),
        FakeResponse(status_code=200),  # Cloudflare
        RuntimeError("Google unreachable"),
    ])
    monkeypatch.setattr(socks5.requests, "Session", lambda: session)

    result = socks5.check_one("198.199.86.11:1080", timeout=5)

    assert result["success"] is True
    assert result["exit_ip"] == "203.0.113.10"
    assert result["https_checks"]["ipify"]["ok"] is True
    assert result["https_checks"]["cloudflare"]["ok"] is True
    assert result["https_checks"]["google"]["ok"] is False
    assert session.trust_env is False
    assert session.proxies["https"] == "socks5h://198.199.86.11:1080"


def test_check_rejects_proxy_that_only_reaches_ip_lookup(monkeypatch):
    import socks5

    session = FakeSession([
        FakeResponse(payload={"ip": "203.0.113.10"}),
        RuntimeError("Cloudflare unreachable"),
        RuntimeError("Google unreachable"),
    ])
    monkeypatch.setattr(socks5.requests, "Session", lambda: session)

    result = socks5.check_one("198.199.86.11:1080", timeout=5)

    assert result["success"] is False
    assert result["exit_ip"] == "203.0.113.10"
    assert "均不可访问" in result["error"]
