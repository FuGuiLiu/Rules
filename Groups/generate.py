# Canonical multi-group rule generator. Python 3.10+; standard library only.
import argparse
import ipaddress
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MANIFEST_DIR = Path(__file__).resolve().parent / 'manifests'
MANIFEST_FILES = (
    'hkbank.json',
    'broker.json',
    'eufinance.json',
    'wallet.json',
    'regionalwallet.json',
    'uscrypto.json',
    'binance.json',
    'okx.json',
    'bybit.json',
    'gemini.json',
    'aitools.json',
    'github.json',
    'x.json',
    'talkatone.json',
    'ecommerce.json',
    'gameplatform.json',
)
# Reviewed intentional first-match overlaps where a narrow exact host in a higher-priority
# group (AITools) precedes a broader suffix in a lower-priority group (GitHub).
INTENTIONAL_OVERLAPS = {
    (
        ('AITools', 'DOMAIN,copilot-proxy.githubusercontent.com'),
        ('GitHub', 'DOMAIN-SUFFIX,githubusercontent.com'),
    ),
    (
        ('AITools', 'DOMAIN,copilot-workspace.githubnext.com'),
        ('GitHub', 'DOMAIN-SUFFIX,githubnext.com'),
    ),
}
# Broad shared cloud / CDN / analytics / Mainland-bank / unrelated root domains
# that must NEVER be captured into any personal service group.
FORBIDDEN_SHARED_ROOTS = {
    'aliyuncs.com', 'alicdn.com', 'alipay.com', 'alipayobjects.com',
    'icbc.com.cn', 'bankofchina.com', 'boc.cn', 'ccb.com', 'abchina.com',
    'abchina.com.cn', 'pingan.com', 'pingan.com.cn', 'sc.com', 'hsbc.com',
    'ocbc.com.cn', 'cloudflare.com', 'cloudfront.net', 'amazonaws.com',
    'akamaihd.net', 'akamaized.net', 'workers.dev', 'fastly.net',
    'fastly-edge.com', 'google.com', 'googleapis.com', 'gstatic.com',
    'youtube.com', 'ytimg.com', 'apple.com', 'microsoft.com', 'vercel.com',
    'stripe.com', 'stripe.network', 'arkoselabs.com', 'appsflyersdk.com',
    'appsflayer.com', 'crashlytics.com', 'app-measurement.com', 'tealiumiq.com',
    'online-metrix.net', 'liveperson.net', 'lpsnmedia.net', 'optimizely.com',
    'tiqcdn.com', 'appdynamics.com', 'mixpanel.com', 'sentry.io',
    'datadoghq.com', 'lytics.io', 'we-stats.com', 'conversionsapigateway.com',
    'assoc-amazon.com', 'ebayrtm.com', 'npmjs.com', 'npmjs.org',
    'npm.community', 'tenor.com', 'ip-api.com',
    'firebaseinstallations.googleapis.com', 'firebaseremoteconfig.googleapis.com',
    'firebaselogging-pa.googleapis.com', 'steampowered.com',
    'steamcommunity.com', 'steamstatic.com', 'steamcontent.com', 'steamserver.net',
}
DOMAIN = re.compile(
    r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+'
    r'[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?'
)
HEADER = '# Generated from Groups/manifests; run python Groups/generate.py.\n'


def matches(rule, hostname):
    kind, domain = rule.split(',')
    hostname = hostname.lower().rstrip('.')
    return hostname == domain or (
        kind == 'DOMAIN-SUFFIX' and hostname.endswith('.' + domain)
    )


def overlaps(left, right):
    return matches(left, right.split(',')[1]) or matches(right, left.split(',')[1])


def is_intentional_overlap(left_pair, right_pair):
    return (left_pair, right_pair) in INTENTIONAL_OVERLAPS or (right_pair, left_pair) in INTENTIONAL_OVERLAPS


def unique_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f'Duplicate JSON key: {key}')
        result[key] = value
    return result


def validate_manifest(data, filename):
    if not isinstance(data, dict) or type(data.get('version')) is not int or data['version'] != 1:
        raise ValueError(f'{filename}: manifest must have integer version: 1')
    name = data.get('name')
    title = data.get('title')
    sections = data.get('sections')
    if not isinstance(name, str) or not re.fullmatch(r'[A-Za-z][A-Za-z0-9]*', name):
        raise ValueError(f'{filename}: invalid group name: {name!r}')
    if not isinstance(title, str) or not title.strip():
        raise ValueError(f'{filename}: missing title')
    if not isinstance(sections, dict) or not sections:
        raise ValueError(f'{filename}: sections must be a non-empty object')

    entries = []
    seen = set()
    for sec_key, sec_obj in sections.items():
        if not isinstance(sec_obj, dict) or not isinstance(sec_obj.get('label'), str):
            raise ValueError(f'{filename}:{sec_key}: missing label')
        rules = sec_obj.get('rules')
        if not isinstance(rules, list) or not rules:
            raise ValueError(f'{filename}:{sec_key}: expected non-empty rules array')
        for rule in rules:
            if not isinstance(rule, str) or rule.count(',') != 1:
                raise ValueError(f'{filename}:{sec_key}: expected policy-free domain rule: {rule!r}')
            kind, domain = rule.split(',')
            if kind not in ('DOMAIN', 'DOMAIN-SUFFIX') or len(domain) > 253 or not DOMAIN.fullmatch(domain):
                raise ValueError(f'{filename}:{sec_key}: illegal domain rule: {rule!r}')
            if domain in FORBIDDEN_SHARED_ROOTS:
                raise ValueError(f'{filename}:{sec_key}: forbidden shared/root domain: {domain}')
            if rule in seen:
                raise ValueError(f'{filename}: duplicate rule: {rule}')
            seen.add(rule)
            entries.append((sec_key, rule))

    for idx, (sec, rule) in enumerate(entries):
        for other_sec, other in entries[idx + 1:]:
            if overlaps(rule, other):
                raise ValueError(f'{filename}: redundant/overlapping rules: {sec}:{rule} / {other_sec}:{other}')

    cidrs = data.get('ipcidr', [])
    if not isinstance(cidrs, list):
        raise ValueError(f'{filename}: ipcidr must be a list')
    seen_cidrs = set()
    networks = []
    for raw in cidrs:
        if not isinstance(raw, str):
            raise ValueError(f'{filename}: ipcidr entry must be string: {raw!r}')
        net = ipaddress.ip_network(raw, strict=True)
        if str(net) != raw:
            raise ValueError(f'{filename}: non-canonical CIDR: {raw!r} != {str(net)!r}')
        if not net.is_global:
            raise ValueError(f'{filename}: non-global CIDR forbidden: {raw}')
        if raw in seen_cidrs:
            raise ValueError(f'{filename}: duplicate CIDR: {raw}')
        for prev in networks:
            if prev.version == net.version and prev.overlaps(net):
                raise ValueError(f'{filename}: overlapping CIDRs: {prev} / {net}')
        seen_cidrs.add(raw)
        networks.append(net)

    return data


def load_all_manifests(manifest_dir=MANIFEST_DIR):
    loaded = []
    all_entries = []
    for filename in MANIFEST_FILES:
        path = manifest_dir / filename
        with path.open(encoding='utf-8') as stream:
            data = validate_manifest(json.load(stream, object_pairs_hook=unique_keys), filename)
        loaded.append(data)
        for sec_obj in data['sections'].values():
            for rule in sec_obj['rules']:
                all_entries.append((data['name'], rule))

    for idx, (g1, r1) in enumerate(all_entries):
        for g2, r2 in all_entries[idx + 1:]:
            if g1 != g2 and overlaps(r1, r2) and not is_intentional_overlap((g1, r1), (g2, r2)):
                raise ValueError(f'Unreviewed cross-group overlap: {g1}:{r1} / {g2}:{r2}')
    return loaded


def render_outputs(manifests, root=ROOT):
    outputs = {}
    for data in manifests:
        name = data['name']
        title = data['title']
        clash_lines = [
            HEADER,
            f'# {title}\n',
            '# 纯非 IP 域名规则（零 IP / 零 ASN，避免触发本地 DNS 解析）\n',
            'payload:\n',
        ]
        surge_lines = [
            HEADER,
            '# =====================================================================\n',
            f'# {title}\n',
            '# 纯非 IP 域名规则，策略在主配置 RULE-SET 后指定\n',
            '# =====================================================================\n',
        ]
        for sec_obj in data['sections'].values():
            clash_lines.append(f"  # {sec_obj['label']}\n")
            surge_lines.append(f"\n# --- {sec_obj['label']} ---\n")
            for rule in sec_obj['rules']:
                clash_lines.append(f'  - {rule}\n')
                surge_lines.append(f'{rule}\n')
        outputs[Path(f'Clash/RuleSet/{name}/{name}.yaml')] = ''.join(clash_lines)
        surge_rel = Path(data.get('surge_path', f'Surge/Ruleset/{name}/{name}.list'))
        outputs[surge_rel] = ''.join(surge_lines)

        cidrs = data.get('ipcidr', [])
        if cidrs:
            clash_ip = [
                HEADER,
                f'# {name} 专属公网 IP 段（Mihomo behavior: ipcidr，规则区配合 no-resolve 使用）\n',
                'payload:\n',
            ] + [f"  - '{cidr}'\n" for cidr in cidrs]
            surge_ip = [
                HEADER,
                '# =====================================================================\n',
                f'# {name} 专属公网 IP 段（全部加 no-resolve，置于 IP 规则区）\n',
                '# =====================================================================\n',
            ]
            for cidr in cidrs:
                kind = 'IP-CIDR6' if ':' in cidr else 'IP-CIDR'
                surge_ip.append(f'{kind},{cidr},no-resolve\n')
            outputs[Path(f'Clash/RuleSet/{name}/{name}IP.yaml')] = ''.join(clash_ip)
            outputs[Path(f'Surge/Ruleset/{name}/{name}IP.list')] = ''.join(surge_ip)

    return outputs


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
    parser = argparse.ArgumentParser(description='Generate or verify all canonical personal service group rulesets.')
    parser.add_argument('--check', action='store_true', help='Verify manifests and generated outputs without writing')
    args = parser.parse_args(argv)
    try:
        manifests = load_all_manifests()
        outputs = render_outputs(manifests)
        if args.check:
            stale = check_outputs(outputs)
            if stale:
                print('Missing/stale generated assets:\n' + '\n'.join(stale), file=sys.stderr)
                return 1
        else:
            write_outputs(outputs)
    except (OSError, ValueError) as error:
        print(f'Group rules: {error}', file=sys.stderr)
        return 1
    print(f'Group rules: {len(outputs)} generated assets ' + ('verified' if args.check else 'written'))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
