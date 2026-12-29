"""Refresh the shared Surge/Mihomo voice list from OpenAI's published JSON on stdin."""

import ipaddress
import json
from pathlib import Path
import sys


def render(data):
    addresses = set()
    for entry in data["prefixes"]:
        net = ipaddress.IPv4Network(entry["ipv4Prefix"])
        if net.prefixlen != 32 or not net.is_global or net.is_multicast:
            raise ValueError(f"Review unexpected prefix before publishing: {net}")
        addresses.add(net.network_address)
    if not addresses:
        raise ValueError("Empty voice list")
    return (
        "# https://openai.com/chatgpt-voice.json\n"
        f"# {data['creationTime']} | {len(addresses)} IPv4 hosts | UDP 3478 only, no-resolve\n"
        + "".join(f"IP-CIDR,{ip}/32\n" for ip in sorted(addresses))
    )


if __name__ == "__main__":
    content = render(json.load(sys.stdin))
    target = Path(__file__).with_name("voice.list")
    if sys.argv[1:] == ["--check"]:
        if target.read_text(encoding="utf-8") != content:
            sys.exit("voice.list needs refresh")
    elif sys.argv[1:]:
        sys.exit("usage: voice.py [--check] < chatgpt-voice.json")
    else:
        target.write_text(content, encoding="utf-8")
