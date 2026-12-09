"""Never-touch list tests (pure logic, no network, no admin).  Run:  py test_excludes.py"""
import sys

from sni import parse_excludes, is_excluded, should_bypass_fast
from config import MODE_ALL, MODE_SELECTIVE

fails = []


def check(name, cond):
    print(("PASS" if cond else "FAIL"), "-", name)
    if not cond:
        fails.append(name)


d, n = parse_excludes({"exclude_domains": ["Example.com", " .blakfystudio.com "],
                       "exclude_ips": ["188.114.96.0/22", "1.2.3.4", "garbage", "2001:db8::/32"]})
check("domains normalised", d == {"example.com", "blakfystudio.com"})
check("bad ip entry skipped, 3 networks kept", len(n) == 3)
check("exact domain excluded", is_excluded("example.com", "9.9.9.9", d, n))
check("subdomain excluded", is_excluded("www.blakfystudio.com", None, d, n))
check("unrelated domain not excluded", not is_excluded("other.com", "9.9.9.9", d, n))
check("cidr member excluded", is_excluded("x.com", "188.114.97.7", d, n))
check("cidr neighbour not excluded", not is_excluded("x.com", "188.114.100.7", d, n))
check("single ip excluded", is_excluded(None, "1.2.3.4", d, n))
check("ipv6 cidr excluded", is_excluded(None, "2001:db8::1", d, n))
check("v4 addr never matches v6 net", not is_excluded(None, "32.1.13.184", d, n))
check("empty settings exclude nothing", not is_excluded("a.com", "8.8.8.8", *parse_excludes({})))
check("None lists tolerated", parse_excludes({"exclude_domains": None, "exclude_ips": None}) == (set(), ()))
check("ALL mode still bypasses a normal site", should_bypass_fast("a.com", MODE_ALL, set()))
check("exclusion wins over ALL", not (should_bypass_fast("example.com", MODE_ALL, set())
                                      and not is_excluded("example.com", None, d, n)))
sys.exit(1 if fails else 0)
