# Canonical Meta ecosystem rule generator. Python 3.10+; standard library only.
import argparse
import ipaddress
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SECTIONS = (
    ('core', 'Meta 核心 / 企业 / 账号中心'),
    ('ai_muse', 'Meta AI / Muse / Muse Spark / Vibes / Llama'),
    ('facebook', 'Facebook / CDN / 像素 / Workplace / Business'),
    ('messenger', 'Messenger'),
    ('instagram', 'Instagram'),
    ('threads', 'Threads'),
    ('whatsapp', 'WhatsApp / 隐私中继'),
    ('oculus_xr', 'Oculus / Meta Quest / Horizon / Mapillary'),
)
SECTION_KEYS = tuple(key for key, _ in SECTIONS)
REQUIRED_RULES = {
    'DOMAIN-SUFFIX,meta.com',
    'DOMAIN-SUFFIX,muse.ai',
    'DOMAIN-SUFFIX,museai.com',
    'DOMAIN-SUFFIX,meta.ai',
    'DOMAIN-SUFFIX,metaaiusercontent.com',
    'DOMAIN-SUFFIX,metaaivm.com',
    'DOMAIN-SUFFIX,ecto1usercontent.com',
    'DOMAIN-SUFFIX,meta-agents-apps.workers.dev',
    'DOMAIN-SUFFIX,facebook.com',
    'DOMAIN-SUFFIX,fbcdn.net',
    'DOMAIN-SUFFIX,instagram.com',
    'DOMAIN-SUFFIX,cdninstagram.com',
    'DOMAIN-SUFFIX,threads.com',
    'DOMAIN-SUFFIX,threads.net',
    'DOMAIN-SUFFIX,whatsapp.com',
    'DOMAIN-SUFFIX,whatsapp.net',
    'DOMAIN-SUFFIX,messenger.com',
    'DOMAIN-SUFFIX,oculus.com',
}
# Broad third-party CDN/service parents that must never be absorbed into Meta.
FORBIDDEN_SHARED_ROOTS = {
    'akamaihd.net', 'akamaized.net', 'cloudfront.net', 'workers.dev',
    'fastly-edge.com', 'fastly.net', 'cloudflare.com', 'arkoselabs.com',
    'stripe.com', 'stripe.network', 'google.com', 'googleapis.com',
    'gstatic.com', 'youtube.com', 'ytimg.com', 'apple.com', 'openai.com',
    'anthropic.com', 'giphy.com', 'tenor.com', 'tenor.co', 'vercel.com',
}
DOMAIN = re.compile(
    r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+'
    r'[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?'
)
HEADER = '# Generated from Meta/rules.json; run python Meta/generate.py.\n'


def matches(rule, hostname):
    kind, domain = rule.split(',')
    hostname = hostname.lower().rstrip('.')
    return hostname == domain or (
        kind == 'DOMAIN-SUFFIX' and hostname.endswith('.' + domain)
    )


def overlaps(left, right):
    return matches(left, right.split(',')[1]) or matches(right, left.split(',')[1])


def validate_rules(data):
    if not isinstance(data, dict) or type(data.get('version')) is not int or data['version'] != 1:
        raise ValueError('Canonical manifest must be an object with integer version: 1')
    sections = data.get('sections')
    if not isinstance(sections, dict) or tuple(sections.keys()) != SECTION_KEYS:
        raise ValueError(f'sections must contain exact ordered keys: {SECTION_KEYS}')

    entries = []
    seen_rules = set()
    for section_key in SECTION_KEYS:
        rules = sections[section_key]
        if not isinstance(rules, list) or not rules:
            raise ValueError(f'{section_key}: expected a non-empty rule array')
        for rule in rules:
            if not isinstance(rule, str) or rule.count(',') != 1:
                raise ValueError(f'{section_key}: expected a policy-free domain rule: {rule!r}')
            kind, domain = rule.split(',')
            if kind not in ('DOMAIN', 'DOMAIN-SUFFIX') or len(domain) > 253 or not DOMAIN.fullmatch(domain):
                raise ValueError(f'{section_key}: illegal domain rule: {rule!r}')
            if domain in FORBIDDEN_SHARED_ROOTS:
                raise ValueError(f'{section_key}: forbidden shared third-party root domain: {domain}')
            if rule in seen_rules:
                raise ValueError(f'Duplicate domain rule: {rule}')
            seen_rules.add(rule)
            entries.append((section_key, rule))

    missing = REQUIRED_RULES - seen_rules
    if missing:
        raise ValueError(f'Missing required Meta ecosystem rules: {sorted(missing)}')

    for idx, (sec, rule) in enumerate(entries):
        for other_sec, other in entries[idx + 1:]:
            if overlaps(rule, other):
                raise ValueError(f'Redundant/overlapping rule: {sec}:{rule} / {other_sec}:{other}')

    cidrs = data.get('ipcidr')
    if not isinstance(cidrs, list) or not cidrs:
        raise ValueError('ipcidr: expected a non-empty CIDR array')
    seen_cidrs = set()
    networks = []
    for raw in cidrs:
        if not isinstance(raw, str):
            raise ValueError(f'ipcidr: expected string CIDR: {raw!r}')
        net = ipaddress.ip_network(raw, strict=True)
        if str(net) != raw:
            raise ValueError(f'ipcidr: non-canonical CIDR representation: {raw!r} != {str(net)!r}')
        if not net.is_global:
            raise ValueError(f'ipcidr: non-global CIDR not allowed: {raw}')
        if raw in seen_cidrs:
            raise ValueError(f'Duplicate CIDR: {raw}')
        for prev in networks:
            if prev.version == net.version and prev.overlaps(net):
                raise ValueError(f'Overlapping CIDRs: {prev} / {net}')
        seen_cidrs.add(raw)
        networks.append(net)

    return data


def unique_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f'Duplicate JSON key: {key}')
        result[key] = value
    return result


def load_rules(path=None):
    path = ROOT / 'Meta/rules.json' if path is None else path
    with Path(path).open(encoding='utf-8') as stream:
        return validate_rules(json.load(stream, object_pairs_hook=unique_keys))


def render_outputs(data):
    validate_rules(data)
    sections = data['sections']
    cidrs = data['ipcidr']

    clash_domain_lines = [
        HEADER,
        '# Meta 全家桶纯域名分流规则（无 IP / 无 IP-ASN，避免触发本地 DNS 解析）\n',
        'payload:\n',
    ]
    surge_domain_lines = [
        HEADER,
        '# =====================================================================\n',
        '# Meta 全家桶专属分流规则（目标策略：Meta）\n',
        '# 纯非 IP 域名规则，涵盖 Meta AI / Muse、Facebook、Instagram、Threads、\n',
        '# WhatsApp、Messenger、Oculus / Quest 等服务。\n',
        '# =====================================================================\n',
    ]
    for key, label in SECTIONS:
        clash_domain_lines.append(f'  # {label}\n')
        surge_domain_lines.append(f'\n# --- {label} ---\n')
        for rule in sections[key]:
            clash_domain_lines.append(f'  - {rule}\n')
            surge_domain_lines.append(f'{rule}\n')

    clash_ip_lines = [
        HEADER,
        '# Meta (AS32934) 官方 IPv4/IPv6 CIDR 段（Mihomo behavior: ipcidr）\n',
        'payload:\n',
    ] + [f"  - '{cidr}'\n" for cidr in cidrs]

    surge_ip_lines = [
        HEADER,
        '# =====================================================================\n',
        '# Meta (AS32934) 官方 IPv4/IPv6 CIDR 规则（全部加 no-resolve 防 DNS 泄露）\n',
        '# =====================================================================\n',
    ]
    for cidr in cidrs:
        kind = 'IP-CIDR6' if ':' in cidr else 'IP-CIDR'
        surge_ip_lines.append(f'{kind},{cidr},no-resolve\n')

    return {
        Path('Clash/RuleSet/Meta/Meta.yaml'): ''.join(clash_domain_lines),
        Path('Clash/RuleSet/Meta/MetaIP.yaml'): ''.join(clash_ip_lines),
        Path('Surge/Ruleset/Meta/Meta.list'): ''.join(surge_domain_lines),
        Path('Surge/Ruleset/Meta/MetaIP.list'): ''.join(surge_ip_lines),
    }


def check_outputs(outputs, root=ROOT):
    return [
        str(path) for path, content in outputs.items()
        if not (root / path).is_file() or (root / path).read_text(encoding='utf-8') != content
    ]


def write_outputs(outputs, root=ROOT):
    for path, content in outputs.items():
        target = root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content.encode('utf-8'))


def main(argv=None):
    parser = argparse.ArgumentParser(description='Generate or check the four canonical Meta rule assets.')
    parser.add_argument('--check', action='store_true', help='Check manifest and generated outputs without writing')
    args = parser.parse_args(argv)
    try:
        outputs = render_outputs(load_rules())
        if args.check:
            stale = check_outputs(outputs)
            if stale:
                print('Missing/stale generated assets:\n' + '\n'.join(stale), file=sys.stderr)
                return 1
        else:
            write_outputs(outputs)
    except (OSError, ValueError) as error:
        print(f'Meta rules: {error}', file=sys.stderr)
        return 1
    print(f'Meta rules: {len(outputs)} generated assets ' + ('verified' if args.check else 'written'))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
