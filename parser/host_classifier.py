"""
Host classification functions.
"""

import ipaddress


# Label an IP address as internal or external
def classify_host(ip_address):

    try:
        ip = ipaddress.ip_address(ip_address)

        # Private ranges are on the local network
        if ip.is_private:
            return "INTERNAL"

        return "EXTERNAL"

    # Invalid addresses are marked unknown
    except ValueError:
        return "UNKNOWN"