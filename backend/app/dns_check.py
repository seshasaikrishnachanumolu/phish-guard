import time
import dns.resolver


def domain_resolves(domain: str) -> bool:
    """
    Backward compatibility (used by old code)
    """
    try:
        dns.resolver.resolve(domain, "A", lifetime=2)
        return True
    except Exception:
        return False


def dns_lookup_details(domain: str):
    """
    Performs real DNS lookup and returns network statistics.

    Returns:
        active(bool)
        dns_server(str|None)
        latency_ms(int|None)
        ips(list[str])
        ttl(int|None)
        error(str|None)
    """
    try:
        resolver = dns.resolver.Resolver()

        # which DNS resolver is actually being used
        dns_server = resolver.nameservers[0] if resolver.nameservers else None

        # measure lookup time
        start = time.time()
        answers = resolver.resolve(domain, "A", lifetime=2)
        latency_ms = int((time.time() - start) * 1000)

        # collect IPs
        ips = [r.address for r in answers]

        # TTL
        ttl = answers.rrset.ttl if answers.rrset else None

        return True, dns_server, latency_ms, ips, ttl, None

    except Exception as e:
        return False, None, None, [], None, str(e)