import pytest

from cybersentinel.ioc import (
    IndicatorType,
    InvalidIndicator,
    IPScope,
    refang,
    validate_domain,
    validate_hash,
    validate_ipv4,
)

# --- refanging -------------------------------------------------------------


@pytest.mark.parametrize(
    ("defanged", "expected"),
    [
        ("evil[.]example", "evil.example"),
        ("evil(.)example", "evil.example"),
        ("evil{.}example", "evil.example"),
        ("evil[dot]example", "evil.example"),
        ("evil[ . ]example", "evil.example"),
        ("198[.]51[.]100[.]7", "198.51.100.7"),
        ("hxxp://evil[.]example/x", "http://evil.example/x"),
        ("hXXps[:]//evil[.]example", "https://evil.example"),
        ("user[@]evil[.]example", "user@evil.example"),
    ],
)
def test_refang(defanged: str, expected: str) -> None:
    assert refang(defanged) == (expected, True)


@pytest.mark.parametrize(
    "text",
    ["plain evil.example", "example dot com", "array[0].value", "hxxpd is not a scheme"],
)
def test_refang_leaves_ordinary_text(text: str) -> None:
    assert refang(text) == (text, False)


# --- IPv4 ------------------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "scope"),
    [
        ("8.8.8.8", IPScope.GLOBAL),
        ("10.20.30.42", IPScope.PRIVATE),
        ("192.168.1.1", IPScope.PRIVATE),
        ("127.0.0.1", IPScope.LOOPBACK),
        ("169.254.10.10", IPScope.LINK_LOCAL),
        ("224.0.0.251", IPScope.MULTICAST),
        ("203.0.113.50", IPScope.DOCUMENTATION),
        ("240.0.0.1", IPScope.RESERVED),
    ],
)
def test_ipv4_scope(value: str, scope: IPScope) -> None:
    indicator = validate_ipv4(value)
    assert indicator.type is IndicatorType.IPV4
    assert indicator.value == value
    assert indicator.ip_scope is scope


@pytest.mark.parametrize(
    "value",
    ["256.1.1.1", "1.2.3", "1.2.3.4.5", "010.1.1.1", "1.2.3.-4", "a.b.c.d", "", "0.0.0.0"],
)
def test_invalid_ipv4(value: str) -> None:
    with pytest.raises(InvalidIndicator):
        validate_ipv4(value)


# --- domains ---------------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("Example.COM", "example.com"),
        ("login.example-portal.test", "login.example-portal.test"),
        ("a.b.c.d.example.org", "a.b.c.d.example.org"),
        ("example.com.", "example.com"),
        ("xn--bcher-kva.example", "xn--bcher-kva.example"),
        ("onet.pl", "onet.pl"),  # ccTLD that is also a file extension: kept
    ],
)
def test_valid_domains(value: str, expected: str) -> None:
    indicator = validate_domain(value)
    assert indicator.type is IndicatorType.DOMAIN
    assert indicator.value == expected


@pytest.mark.parametrize(
    ("value", "reason"),
    [
        ("localhost", "two labels"),
        ("-bad.example", "invalid characters"),
        ("bad-.example", "invalid characters"),
        ("under_score.example", "invalid characters"),
        ("a..example", "invalid characters"),
        ("example.123", "alphabetic"),
        ("example.c", "alphabetic"),
        ("powershell.exe", "file extension"),
        ("out.dmp", "file extension"),
        ("invoice.pdf", "file extension"),
        ("dc01.corp.local", "internal-only"),
        ("x" * 64 + ".example", "invalid characters"),
        ("a." * 127 + "example", "1-253"),
    ],
)
def test_invalid_domains(value: str, reason: str) -> None:
    with pytest.raises(InvalidIndicator, match=reason):
        validate_domain(value)


def test_structured_domain_field_allows_extension_like_tld() -> None:
    # .zip is a real TLD; when a field explicitly says "domain", trust it.
    assert validate_domain("update.zip", strict=False).value == "update.zip"
    with pytest.raises(InvalidIndicator):
        validate_domain("update.zip")


# --- hashes ----------------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "kind"),
    [
        ("44D88612FEA8A8F36DE82E1278ABB02F", IndicatorType.MD5),
        ("3395856ce81f2b7382dee72602f798b642f14140", IndicatorType.SHA1),
        ("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f", IndicatorType.SHA256),
    ],
)
def test_valid_hashes(value: str, kind: IndicatorType) -> None:
    indicator = validate_hash(value)
    assert indicator.type is kind
    assert indicator.value == value.lower()


@pytest.mark.parametrize(
    ("value", "reason"),
    [
        ("44d88612fea8a8f36de82e1278abb02", "length"),
        ("44d88612fea8a8f36de82e1278abb02fz", "hexadecimal"),
        ("0" * 32, "placeholder"),
        ("f" * 64, "placeholder"),
        ("a" * 48, "length"),
    ],
)
def test_invalid_hashes(value: str, reason: str) -> None:
    with pytest.raises(InvalidIndicator, match=reason):
        validate_hash(value)
