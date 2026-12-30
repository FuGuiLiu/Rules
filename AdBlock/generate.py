# Canonical categorized AdBlock / HTTPDNS / Allowlist rule generator.
# Python 3.10+; standard library only.
import argparse
import ipaddress
import json
import re
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MANIFEST_DIR = Path(__file__).resolve().parent / 'manifests'
MANIFEST_FILES = (
    'allowlist.json',
    'splash.json',
    'ad-sdk.json',
    'telemetry.json',
    'tv-ott.json',
    'httpdns-domain.json',
    'httpdns-ip.json',
)

# High-value root / shared business domains that MUST NEVER be placed into Block manifests.
FORBIDDEN_BLOCK_ROOTS = {
    'qq.com', 'weixin.qq.com', 'wechat.com', 'weixin.com', 'tencent.com',
    'alipay.com', 'taobao.com', 'tmall.com', 'alicdn.com', 'aliyuncs.com', 'alibaba.com',
    'jd.com', '360buyimg.com', 'pinduoduo.com', 'pdd.cn',
    'bytedance.com', 'douyin.com', 'snssdk.com', 'bytecdn.cn',
    'bilibili.com', 'bilivideo.com', 'hdslb.com', 'biliapi.com', 'biliapi.net',
    '163.com', '126.com', '126.net', 'netease.com', 'netease.im', 'gameviewer.com',
    'xiaohongshu.com', 'xhscdn.com', 'zhihu.com', 'weibo.com', 'weibo.cn',
    'meituan.com', 'meituan.net', 'quark.cn', 'uc.cn', 'youku.com', 'iqiyi.com',
    'mi.com', 'xiaomi.com', 'miwifi.com', 'huawei.com', 'apple.com', 'icloud.com',
    'google.com', 'googleapis.com', 'gstatic.com', 'youtube.com', 'googlevideo.com',
    'microsoft.com', 'azure.com', 'live.com', 'github.com', 'githubusercontent.com',
    'openai.com', 'chatgpt.com', 'anthropic.com', 'claude.ai', 'cloudflare.com',
    'steampowered.com', 'steamcommunity.com', 'steamcontent.com', 'steamserver.net',
    'icbc.com.cn', 'abchina.com.cn', 'ccb.com', 'boc.cn', 'cmbchina.com',
    'alidns.com', 'doh.pub',
}

# Protected normal public DNS / DoH IPs that MUST NEVER be blocked in httpdns-ip.
PROTECTED_DNS_IPS = {
    ipaddress.ip_address('223.5.5.5'),
    ipaddress.ip_address('223.6.6.6'),
    ipaddress.ip_address('119.29.29.29'),
    ipaddress.ip_address('1.12.12.12'),
    ipaddress.ip_address('120.53.53.53'),
    ipaddress.ip_address('180.76.76.76'),
    ipaddress.ip_address('114.114.114.114'),
    ipaddress.ip_address('1.1.1.1'),
    ipaddress.ip_address('8.8.8.8'),
    ipaddress.ip_address('8.8.4.4'),
}

DOMAIN = re.compile(
    r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+'
    r'[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?'
)
HEADER = '# Generated from AdBlock/manifests; run python3 -B AdBlock/generate.py.\n'

UPSTREAM_ADBLOCK_SOURCES = (
    ('skk_domainset', 'domainset', 'https://ruleset.skk.moe/List/domainset/reject.conf'),
    ('skk_nonip', 'ruleset', 'https://ruleset.skk.moe/List/non_ip/reject.conf'),
    ('awavenue', 'domainset', 'https://raw.githubusercontent.com/TG-Twilight/AWAvenue-Ads-Rule/main/Filters/AWAvenue-Ads-Rule-Surge.list'),
)


def matches(rule, hostname):
    kind, domain = rule.split(',')
    hostname = hostname.lower().rstrip('.')
    return hostname == domain or (
        kind == 'DOMAIN-SUFFIX' and hostname.endswith('.' + domain)
    )


def overlaps(left, right):
    return matches(left, right.split(',')[1]) or matches(right, left.split(',')[1])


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
    category = data.get('category')
    target = data.get('target')
    title = data.get('title')
    sections = data.get('sections')
    if not isinstance(category, str) or not re.fullmatch(r'[a-z][a-z0-9-]*', category):
        raise ValueError(f'{filename}: invalid category: {category!r}')
    if target not in ('allow', 'block', 'httpdns-ip'):
        raise ValueError(f'{filename}: invalid target: {target!r}')
    if not isinstance(title, str) or not title.strip():
        raise ValueError(f'{filename}: missing title')
    if not isinstance(sections, dict) or not sections:
        raise ValueError(f'{filename}: sections must be a non-empty object')

    seen_rules = set()
    domain_entries = []
    seen_cidrs = set()
    networks = []

    for sec_key, sec_obj in sections.items():
        if not isinstance(sec_obj, dict) or not isinstance(sec_obj.get('label'), str):
            raise ValueError(f'{filename}:{sec_key}: missing label')

        if target == 'httpdns-ip':
            if 'rules' in sec_obj:
                raise ValueError(f'{filename}:{sec_key}: httpdns-ip manifest must not contain domain rules')
            cidrs = sec_obj.get('ipcidr')
            if not isinstance(cidrs, list) or not cidrs:
                raise ValueError(f'{filename}:{sec_key}: expected non-empty ipcidr array')
            for raw in cidrs:
                if not isinstance(raw, str):
                    raise ValueError(f'{filename}:{sec_key}: ipcidr entry must be string: {raw!r}')
                net = ipaddress.ip_network(raw, strict=True)
                if str(net) != raw:
                    raise ValueError(f'{filename}:{sec_key}: non-canonical CIDR: {raw!r} != {str(net)!r}')
                if not net.is_global:
                    raise ValueError(f'{filename}:{sec_key}: non-global CIDR forbidden: {raw}')
                for protected in PROTECTED_DNS_IPS:
                    if protected.version == net.version and protected in net:
                        raise ValueError(f'{filename}:{sec_key}: CIDR {raw} blocks protected DNS IP {protected}')
                if raw in seen_cidrs:
                    raise ValueError(f'{filename}: duplicate CIDR: {raw}')
                for prev in networks:
                    if prev.version == net.version and prev.overlaps(net):
                        raise ValueError(f'{filename}: overlapping CIDRs: {prev} / {net}')
                seen_cidrs.add(raw)
                networks.append(net)
        else:
            if 'ipcidr' in sec_obj:
                raise ValueError(f'{filename}:{sec_key}: domain manifest must not contain ipcidr (zero DNS leak)')
            rules = sec_obj.get('rules')
            if not isinstance(rules, list) or not rules:
                raise ValueError(f'{filename}:{sec_key}: expected non-empty rules array')
            for rule in rules:
                if not isinstance(rule, str) or rule.count(',') != 1:
                    raise ValueError(f'{filename}:{sec_key}: expected policy-free domain rule: {rule!r}')
                kind, domain = rule.split(',')
                if kind not in ('DOMAIN', 'DOMAIN-SUFFIX') or len(domain) > 253 or not DOMAIN.fullmatch(domain):
                    raise ValueError(f'{filename}:{sec_key}: illegal domain rule: {rule!r}')
                if target == 'block' and domain in FORBIDDEN_BLOCK_ROOTS:
                    raise ValueError(f'{filename}:{sec_key}: forbidden root/business domain in block list: {domain}')
                if rule in seen_rules:
                    raise ValueError(f'{filename}: duplicate rule: {rule}')
                seen_rules.add(rule)
                domain_entries.append((sec_key, rule))

    for idx, (sec, rule) in enumerate(domain_entries):
        for other_sec, other in domain_entries[idx + 1:]:
            if overlaps(rule, other):
                raise ValueError(f'{filename}: redundant/overlapping rules: {sec}:{rule} / {other_sec}:{other}')

    return data


def load_all_manifests(manifest_dir=MANIFEST_DIR):
    loaded = []
    allow_rules = []
    block_rules = []
    for filename in MANIFEST_FILES:
        path = manifest_dir / filename
        with path.open(encoding='utf-8') as stream:
            data = validate_manifest(json.load(stream, object_pairs_hook=unique_keys), filename)
        loaded.append(data)
        if data['target'] == 'allow':
            for sec_obj in data['sections'].values():
                for rule in sec_obj['rules']:
                    allow_rules.append((data['category'], rule))
        elif data['target'] == 'block':
            for sec_obj in data['sections'].values():
                for rule in sec_obj['rules']:
                    block_rules.append((data['category'], rule))

    # Zero overlap across block categories
    for idx, (c1, r1) in enumerate(block_rules):
        for c2, r2 in block_rules[idx + 1:]:
            if overlaps(r1, r2):
                raise ValueError(f'Cross-category block overlap: {c1}:{r1} / {c2}:{r2}')

    # Zero conflict between allowlist and block categories
    for ac, ar in allow_rules:
        for bc, br in block_rules:
            if overlaps(ar, br):
                raise ValueError(f'Allow/Block conflict: {ac}:{ar} vs {bc}:{br}')

    return loaded


def _qx_domain(rule, policy):
    kind, domain = rule.split(',')
    qx_kind = 'host' if kind == 'DOMAIN' else 'host-suffix'
    return f'{qx_kind}, {domain}, {policy}'


def render_outputs(manifests):
    outputs = {}
    allow_manifests = [m for m in manifests if m['target'] == 'allow']
    block_manifests = [m for m in manifests if m['target'] == 'block']
    ip_manifests = [m for m in manifests if m['target'] == 'httpdns-ip']

    # 1. Allowlist (Surge / Clash / QX)
    s_allow = [
        HEADER,
        '# =====================================================================\n',
        '# 免证书去广告误杀护栏（置于上游去广告规则之前，目标策略：DIRECT）\n',
        '# =====================================================================\n',
    ]
    c_allow = [
        HEADER,
        '# 免证书去广告误杀护栏（纯非 IP 域名规则，目标策略：DIRECT）\n',
        'payload:\n',
    ]
    q_allow = [
        HEADER,
        '# 免证书去广告误杀护栏（原生 3 列 Quantumult X 格式）\n',
    ]
    for m in allow_manifests:
        for sec in m['sections'].values():
            s_allow.append(f"\n# --- {sec['label']} ---\n")
            c_allow.append(f"  # {sec['label']}\n")
            q_allow.append(f"\n# --- {sec['label']} ---\n")
            for rule in sec['rules']:
                s_allow.append(f'{rule}\n')
                c_allow.append(f'  - {rule}\n')
                q_allow.append(f"{_qx_domain(rule, 'direct')}\n")

    outputs[Path('Surge/Ruleset/AdBlock/Allow.list')] = ''.join(s_allow)
    outputs[Path('Clash/RuleSet/AdBlock/Allow.yaml')] = ''.join(c_allow)
    outputs[Path('QuantumultX/Filter/AdBlock/Allow.list')] = ''.join(q_allow)

    # 2. Categorized Block (pure non-IP domains: splash + ad-sdk + telemetry + tv-ott + httpdns-domain)
    s_block = [
        HEADER,
        '# =====================================================================\n',
        '# 个人分类去广告与 HTTPDNS 补充规则（纯非 IP 域名，零 DNS 泄露）\n',
        '# 分类来源：splash / ad-sdk / telemetry / tv-ott / httpdns-domain\n',
        '# 建议置于 Allow.list 之后、上游 AWAvenue / skk.moe 之前，不开启 pre-matching\n',
        '# =====================================================================\n',
    ]
    c_block = [
        HEADER,
        '# 个人分类去广告与 HTTPDNS 补充规则（纯非 IP 域名，behavior: classical）\n',
        'payload:\n',
    ]
    q_block = [
        HEADER,
        '# 个人分类去广告与 HTTPDNS 补充规则（原生 3 列 Quantumult X 格式）\n',
    ]
    for m in block_manifests:
        cat_hdr = f"[{m['category']}] {m['title']}"
        s_block.append(f'\n# ========== {cat_hdr} ==========\n')
        c_block.append(f'\n  # === {cat_hdr} ===\n')
        q_block.append(f'\n# ========== {cat_hdr} ==========\n')
        for sec in m['sections'].values():
            s_block.append(f"# --- {sec['label']} ---\n")
            c_block.append(f"  # {sec['label']}\n")
            q_block.append(f"# --- {sec['label']} ---\n")
            for rule in sec['rules']:
                s_block.append(f'{rule}\n')
                c_block.append(f'  - {rule}\n')
                q_block.append(f"{_qx_domain(rule, 'reject')}\n")

    outputs[Path('Surge/Ruleset/AdBlock/Block.list')] = ''.join(s_block)
    outputs[Path('Clash/RuleSet/AdBlock/Block.yaml')] = ''.join(c_block)
    outputs[Path('QuantumultX/Filter/AdBlock/Block.list')] = ''.join(q_block)

    # 3. Hardcoded HTTPDNS dedicated IPs (strictly no-resolve, placed in post-IP section)
    s_ip = [
        HEADER,
        '# =====================================================================\n',
        '# 主流云厂商硬编码 HTTPDNS 专用 IP（全部加 no-resolve，置于后置 IP 规则区）\n',
        '# 建议策略：REJECT（快速拒绝促使 App 自动回退走系统/网关加密 DNS）\n',
        '# =====================================================================\n',
    ]
    c_ip = [
        HEADER,
        '# 主流云厂商硬编码 HTTPDNS 专用 IP（Mihomo behavior: ipcidr，规则区配合 no-resolve）\n',
        'payload:\n',
    ]
    q_ip = [
        HEADER,
        '# 主流云厂商硬编码 HTTPDNS 专用 IP（原生 3 列 Quantumult X 格式）\n',
    ]
    for m in ip_manifests:
        for sec in m['sections'].values():
            s_ip.append(f"\n# --- {sec['label']} ---\n")
            c_ip.append(f"  # {sec['label']}\n")
            q_ip.append(f"\n# --- {sec['label']} ---\n")
            for cidr in sec['ipcidr']:
                s_kind = 'IP-CIDR6' if ':' in cidr else 'IP-CIDR'
                q_kind = 'ip6-cidr' if ':' in cidr else 'ip-cidr'
                s_ip.append(f'{s_kind},{cidr},no-resolve\n')
                c_ip.append(f"  - '{cidr}'\n")
                q_ip.append(f'{q_kind}, {cidr}, reject\n')

    outputs[Path('Surge/Ruleset/AdBlock/HttpDnsIP.list')] = ''.join(s_ip)
    outputs[Path('Clash/RuleSet/AdBlock/HttpDnsIP.yaml')] = ''.join(c_ip)
    outputs[Path('QuantumultX/Filter/AdBlock/HttpDnsIP.list')] = ''.join(q_ip)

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


def check_upstream_redundancy(manifests):
    """Online check: find curated Block domains already covered by upstream skk.moe or AWAvenue."""
    up_exact, up_suffix, up_kw = set(), set(), set()
    for name, kind, url in UPSTREAM_ADBLOCK_SOURCES:
        req = urllib.request.Request(url, headers={'User-Agent': 'Rules-AdBlock-Audit/1.0'})
        with urllib.request.urlopen(req, timeout=20) as resp:
            text = resp.read().decode('utf-8', errors='replace')
        for raw in text.splitlines():
            s = raw.strip()
            if not s or s.startswith(('#', '//', ';')):
                continue
            if kind == 'domainset':
                if s.startswith('.'):
                    up_suffix.add(s[1:].lower())
                else:
                    up_exact.add(s.lower())
            else:
                parts = [p.strip() for p in s.split(',')]
                if len(parts) < 2:
                    continue
                rk, rv = parts[0].upper(), parts[1].lower()
                if rk == 'DOMAIN':
                    up_exact.add(rv)
                elif rk == 'DOMAIN-SUFFIX':
                    up_suffix.add(rv)
                elif rk == 'DOMAIN-KEYWORD':
                    up_kw.add(rv)

    def covered(domain):
        d = domain.lower()
        if d in up_exact or d in up_suffix:
            return True
        parts = d.split('.')
        for i in range(1, len(parts)):
            if '.'.join(parts[i:]) in up_suffix:
                return True
        return any(k in d for k in up_kw)

    redundant = []
    for m in manifests:
        if m['target'] != 'block':
            continue
        for sec_key, sec in m['sections'].items():
            for rule in sec['rules']:
                dom = rule.split(',')[1]
                if covered(dom):
                    redundant.append((m['category'], sec_key, rule))
    return redundant


def main(argv=None):
    parser = argparse.ArgumentParser(description='Generate or verify categorized AdBlock/HTTPDNS/Allowlist rulesets.')
    parser.add_argument('--check', action='store_true', help='Verify manifests and generated outputs without writing')
    parser.add_argument('--check-upstream', action='store_true', help='Check if any curated block domains are now covered by skk.moe / AWAvenue')
    args = parser.parse_args(argv)
    try:
        manifests = load_all_manifests()
        outputs = render_outputs(manifests)
        if args.check:
            stale = check_outputs(outputs)
            if stale:
                print('Missing/stale generated assets:\n' + '\n'.join(stale), file=sys.stderr)
                return 1
        elif not args.check_upstream:
            write_outputs(outputs)

        if args.check_upstream:
            redundant = check_upstream_redundancy(manifests)
            if redundant:
                print(f'Upstream already covers {len(redundant)} curated rule(s) (candidates to prune):')
                for cat, sec, rule in redundant:
                    print(f'  - [{cat}/{sec}] {rule}')
            else:
                print('Upstream deduplication check: 0 redundant rules (all curated rules are unique gap-fills!)')
            return 0
    except (OSError, ValueError) as error:
        print(f'AdBlock rules: {error}', file=sys.stderr)
        return 1
    print(f'AdBlock rules: {len(outputs)} generated assets ' + ('verified' if args.check else 'written'))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
