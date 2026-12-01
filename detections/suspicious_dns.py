"""
Detect suspicious DNS lookups.
"""

import math
from collections import Counter

# A single part of a name this long is unusual
MAX_LABEL_LENGTH = 40

# A whole name this long is unusual
MAX_DOMAIN_LENGTH = 75

# Randomness needed for a name to look generated
MIN_ENTROPY = 4.0

# Shortest part checked for randomness
MIN_RANDOM_LENGTH = 20

# Different subdomains of one domain before it looks like tunnelling
MAX_UNIQUE_SUBDOMAINS = 30

# Lookups that are always normal
IGNORED_SUFFIXES = (".in-addr.arpa", ".ip6.arpa", ".local")


# Measure how random a string looks
def entropy(text):

    counts = Counter(text)

    return -sum(
        (count / len(text)) * math.log2(count / len(text))
        for count in counts.values()
    )


# Get the main domain, such as example.com
def base_domain(domain):

    return ".".join(domain.split(".")[-2:])


# Check one name for signs of tunnelling or generated domains
def check_domain(domain):

    labels = domain.split(".")[:-2]

    if len(domain) >= MAX_DOMAIN_LENGTH:
        return "Long domain name"

    for label in labels:

        if len(label) >= MAX_LABEL_LENGTH:
            return "Long subdomain"

        if len(label) >= MIN_RANDOM_LENGTH and entropy(label) >= MIN_ENTROPY:
            return "Random-looking subdomain"

    return None


# Find hosts making suspicious DNS lookups
def detect_suspicious_dns(queries):

    # One alert per host and domain
    grouped = {}

    # Unique subdomains each host looked up under each domain
    subdomains = {}

    for query in queries:

        domain = query["domain"]

        if not domain or domain.endswith(IGNORED_SUFFIXES):
            continue

        key = (query["src"], base_domain(domain))

        subdomains.setdefault(key, set()).add(domain)

        reason = check_domain(domain)

        if reason and key not in grouped:
            grouped[key] = {
                "severity": "MEDIUM",
                "type": "Suspicious DNS",
                "source": query["src"],
                "domain": key[1],
                "reason": reason,
                "example": domain
            }

    # Lots of different subdomains can mean data hidden in lookups
    for key, names in subdomains.items():

        if len(names) >= MAX_UNIQUE_SUBDOMAINS and key not in grouped:
            grouped[key] = {
                "severity": "MEDIUM",
                "type": "Suspicious DNS",
                "source": key[0],
                "domain": key[1],
                "reason": f"{len(names)} unique subdomains",
                "example": sorted(names)[0]
            }

    return list(grouped.values())
