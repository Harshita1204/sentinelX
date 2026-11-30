"""Thin, safe wrapper around nftables.

Everything lives in a dedicated `inet sentinelx` table inside the container's
network namespace. IPs are validated before they reach the `nft` command and
commands are run without a shell.
"""
import ipaddress
import json
import subprocess

TABLE = "sentinelx"

RULESET = f"""
table inet {TABLE} {{
    set blocked {{
        type ipv4_addr
        flags timeout
    }}
    chain input {{
        type filter hook input priority 0; policy accept;
        ip saddr @blocked counter drop
    }}
}}
"""


def _nft(*args: str, stdin: str | None = None) -> str:
    res = subprocess.run(
        ["nft", *args], input=stdin, capture_output=True, text=True, check=False
    )
    if res.returncode != 0:
        raise RuntimeError(f"nft {' '.join(args)} failed: {res.stderr.strip()}")
    return res.stdout


def _ip(value: str) -> str:
    return str(ipaddress.IPv4Address(value))  # raises ValueError if invalid


def setup() -> None:
    """(Re)create our table from scratch."""
    try:
        _nft("delete", "table", "inet", TABLE)
    except RuntimeError:
        pass  # table did not exist yet
    _nft("-f", "-", stdin=RULESET)


def block(ip: str, timeout_s: int) -> None:
    _nft("add", "element", "inet", TABLE, "blocked",
         f"{{ {_ip(ip)} timeout {int(timeout_s)}s }}")


def unblock(ip: str) -> None:
    _nft("delete", "element", "inet", TABLE, "blocked", f"{{ {_ip(ip)} }}")


def flush() -> None:
    _nft("flush", "set", "inet", TABLE, "blocked")


def blocked() -> list[dict]:
    """Return [{'ip': ..., 'expires': seconds_left}, ...]."""
    data = json.loads(_nft("-j", "list", "set", "inet", TABLE, "blocked"))
    out = []
    for item in data.get("nftables", []):
        for elem in item.get("set", {}).get("elem", []):
            if isinstance(elem, dict) and "elem" in elem:
                e = elem["elem"]
                out.append({"ip": e.get("val"), "expires": e.get("expires")})
            else:
                out.append({"ip": elem, "expires": None})
    return out
