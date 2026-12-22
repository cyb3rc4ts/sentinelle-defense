"""SSH blocking with nftables, applied in one transaction."""
import ipaddress
import subprocess

TABLE = "inet sentinelle"


def protected(ip, never):
    address = ipaddress.ip_address(ip)
    return address.is_loopback or any(address in network for network in never)


def script(blocks, never=(), ports=(22,)):
    ports = ", ".join(str(int(port)) for port in ports)
    lines = [
        f"add table {TABLE}",
        f"add set {TABLE} blocked4 {{ type ipv4_addr; flags timeout; }}",
        f"add set {TABLE} blocked6 {{ type ipv6_addr; flags timeout; }}",
        f"add chain {TABLE} input {{ type filter hook input priority -10; policy accept; }}",
        f"flush chain {TABLE} input",
        f"add rule {TABLE} input ip saddr @blocked4 tcp dport {{ {ports} }} drop",
        f"add rule {TABLE} input ip6 saddr @blocked6 tcp dport {{ {ports} }} drop",
        f"flush set {TABLE} blocked4",
        f"flush set {TABLE} blocked6",
    ]
    for ip, seconds in blocks.items():
        # "fe80::1%..." accepts any text after the %, so we refuse it
        if "%" in ip:
            continue
        address = ipaddress.ip_address(ip)
        duration = min(int(seconds), 86400)
        if duration > 0 and not protected(ip, never):
            lines.append(f"add element {TABLE} blocked{address.version} "
                         f"{{ {address} timeout {duration}s }}")
    return "\n".join(lines) + "\n"


def apply(text):
    subprocess.run(["nft", "-f", "-"], input=text, text=True, check=True, timeout=10)
