import socket
import time
from typing import Optional, Tuple

import dns.resolver
from fastapi import APIRouter

router = APIRouter()


def _get_local_ip() -> Optional[str]:
    """Best-effort local IP for demo purposes."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return None


def _get_default_dns_server() -> Optional[str]:
    """Returns the first configured resolver IP (system/OS resolver)."""
    try:
        r = dns.resolver.get_default_resolver()
        if r.nameservers:
            return r.nameservers[0]
    except Exception:
        pass
    return None


def _dns_query_latency_ms(domain: str = "google.com") -> Tuple[Optional[int], str]:
    """
    Measures DNS latency by resolving A record.
    Returns (latency_ms, result_status)
    """
    try:
        resolver = dns.resolver.Resolver()
        start = time.time()
        resolver.resolve(domain, "A", lifetime=2)
        ms = int((time.time() - start) * 1000)
        return ms, "OK"
    except Exception:
        return None, "FAIL"


@router.get("/netstats")
def netstats():
    dns_server = _get_default_dns_server() or "Unknown"
    latency_ms, dns_status = _dns_query_latency_ms("google.com")
    local_ip = _get_local_ip() or "Unknown"

    status = "OK" if dns_status == "OK" else "DEGRADED"

    return {
        "status": status,
        "dns_server": dns_server,
        "dns_latency_ms": latency_ms if latency_ms is not None else "N/A",
        "local_ip": local_ip,
        "updated_at": int(time.time()),
    }