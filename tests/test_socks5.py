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
