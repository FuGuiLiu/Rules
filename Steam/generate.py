# Canonical Steam rule generator. Python 3.10+; standard library only.
import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CATEGORIES = ('service', 'download', 'connection')
CONNECTION_RULES = {
    'DOMAIN-SUFFIX,cm.steampowered.com',
    'DOMAIN-SUFFIX,steamserver.net',
}
REQUIRED_SERVICE = {
    'DOMAIN-SUFFIX,steampowered.com',
    'DOMAIN-SUFFIX,steamcommunity.com',
    'DOMAIN-SUFFIX,steamstatic.com',
}
# Shared CDN parents are not Steam-specific download exceptions.
SHARED_CDN_ROOTS = {
    'akamaihd.net', 'akamaized.net', 'aliyuncs.com', 'alicdn.com',
    'bscstorage.net', 'clngaa.com', 'eccdnx.com', 'pinyuncloud.com',
    'queniujq.cn', 'pphimalayanrt.com', '8686c.com', 'cloudfront.net',
    'fastly.net', 'blob.core.windows.net',
}
DOMAIN = re.compile(
    r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+'
    r'[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?'
)
HEADER = '# Generated from Steam/rules.json; run python Steam/generate.py.\n'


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
    entries = []
    seen = set()
    for category in CATEGORIES:
        rules = data.get(category)
        if not isinstance(rules, list) or not rules:
            raise ValueError(f'{category}: expected a non-empty rule array')
        for rule in rules:
            if not isinstance(rule, str) or rule.count(',') != 1:
                raise ValueError(f'{category}: expected a policy-free domain rule: {rule!r}')
            kind, domain = rule.split(',')
            if kind not in ('DOMAIN', 'DOMAIN-SUFFIX') or len(domain) > 253 or not DOMAIN.fullmatch(domain):
                raise ValueError(f'{category}: illegal domain rule: {rule!r}')
            if rule in seen:
                raise ValueError(f'Duplicate rule: {rule}')
            if category != 'service' and domain in SHARED_CDN_ROOTS:
                raise ValueError(f'{category}: shared CDN parent is not a narrow exception: {domain}')
            seen.add(rule)
            entries.append((category, rule))
    if not REQUIRED_SERVICE.issubset(data['service']):
        raise ValueError('Service must cover authentication, community and UI static resources')
    if set(data['connection']) != CONNECTION_RULES:
        raise ValueError('Connection must contain only the two reviewed CM/server suffixes')
    if 'DOMAIN,steamcdn-a.akamaihd.net' not in data['download']:
        raise ValueError('Preserve the exact steamcdn-a.akamaihd.net download exception')
    for index, (category, rule) in enumerate(entries):
        for other_category, other in entries[index + 1:]:
            if not overlaps(rule, other):
                continue
            intentional_cm = (
                category == 'service' and other_category == 'connection'
                and rule == 'DOMAIN-SUFFIX,steampowered.com'
                and other == 'DOMAIN-SUFFIX,cm.steampowered.com'
            )
            if not intentional_cm:
                raise ValueError(f'Unreviewed overlap: {category}:{rule} / {other_category}:{other}')
    return data


def unique_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f'Duplicate JSON key: {key}')
        result[key] = value
    return result


def load_rules(path=None):
    path = ROOT / 'Steam/rules.json' if path is None else path
    with Path(path).open(encoding='utf-8') as stream:
        return validate_rules(json.load(stream, object_pairs_hook=unique_keys))


def render_outputs(data):
    validate_rules(data)
    outputs = {}
    for category in CATEGORIES:
        name = category.title()
        outputs[Path(f'Clash/RuleSet/Steam/{name}.yaml')] = (
            HEADER + 'payload:\n' + ''.join(f'  - {rule}\n' for rule in data[category])
        )
        outputs[Path(f'Surge/Ruleset/Steam/{name}.list')] = (
            HEADER + ''.join(f'{rule}\n' for rule in data[category])
        )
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
    parser = argparse.ArgumentParser(description='Generate or check only the six canonical Steam rule assets.')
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
        print(f'Steam rules: {error}', file=sys.stderr)
        return 1
    print(f'Steam rules: {len(outputs)} generated assets ' + ('verified' if args.check else 'written'))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
