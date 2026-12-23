"""Blocking rules shared by main_working.py and dpi_mt.py.

The C++ sources each define this class themselves, with identical behavior.
Domain rules are simple case-sensitive substring matches.
"""

from .compat import err, out
from .dpi_types import app_type_from_string, parse_ip


class BlockingRules:
    def __init__(self):
        self.blocked_ips = set()
        self.blocked_apps = set()
        self.blocked_domains = []

    def block_ip(self, ip):
        self.blocked_ips.add(parse_ip(ip))
        out(f"[Rules] Blocked IP: {ip}")

    def block_app(self, name):
        app = app_type_from_string(name)
        if app is None:
            err(f"[Rules] Unknown app: {name}")
            return
        self.blocked_apps.add(app)
        out(f"[Rules] Blocked app: {name}")

    def block_domain(self, domain):
        self.blocked_domains.append(domain)
        out(f"[Rules] Blocked domain: {domain}")

    def is_blocked(self, src_ip, app, sni):
        if src_ip in self.blocked_ips or app in self.blocked_apps:
            return True
        return any(domain in sni for domain in self.blocked_domains)
