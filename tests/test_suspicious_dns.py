from detections.suspicious_dns import detect_suspicious_dns, entropy


# Build a test lookup
def make_query(domain, src="192.168.1.10"):
    return {"src": src, "domain": domain}


# Normal websites don't raise alerts
def test_normal_domains():
    queries = [make_query(d) for d in ("www.google.com", "github.com",
                                       "login.microsoftonline.com")]

    assert detect_suspicious_dns(queries) == []


# Very long subdomains are flagged
def test_long_subdomain():
    alerts = detect_suspicious_dns([make_query("a" * 45 + ".evil.com")])

    assert alerts[0]["reason"] == "Long subdomain"
    assert alerts[0]["domain"] == "evil.com"


# Random-looking subdomains are flagged
def test_random_subdomain():
    alerts = detect_suspicious_dns([make_query("x9k2qm7vb4tz8wp1lr6d.evil.com")])

    assert alerts[0]["reason"] == "Random-looking subdomain"


# Lots of different subdomains looks like tunnelling
def test_many_subdomains():
    queries = [make_query(f"chunk{n}.evil.com") for n in range(35)]

    alerts = detect_suspicious_dns(queries)

    assert len(alerts) == 1
    assert alerts[0]["reason"] == "35 unique subdomains"


# Reverse lookups are ignored
def test_reverse_lookups_ignored():
    queries = [make_query(f"{n}.1.168.192.in-addr.arpa") for n in range(40)]

    assert detect_suspicious_dns(queries) == []


# Repeated text is less random than mixed text
def test_entropy():
    assert entropy("aaaaaaaa") == 0
    assert entropy("abcdefgh") == 3
