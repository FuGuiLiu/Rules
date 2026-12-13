# Canonical Quantumult X native filter generator. Python 3.10+; standard library only.
# Reads single-source-of-truth manifests from Groups/, Meta/, Steam/, and curated Surge
# lists (Claude, OpenAI, Stripe, Custom) to emit pure native 3-column Quantumult X filters
# (opt-parser=false) with strict domain/IP separation and zero DNS-leak invariants.
import argparse
import ipaddress
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from Groups import generate as grp_gen
from Meta import generate as meta_gen
from Steam import generate as steam_gen

HEADER = '# Generated from canonical manifests; run python QuantumultX/generate.py.\n'

# Mapping from canonical manifest name -> Quantumult X policy tag used as 3rd column.
# (In [filter_remote], force-policy=<Policy> overrides this column; keeping the real
# policy name here also makes every list self-describing and valid even without force-policy.)
GROUP_POLICY = {
    'HKBank': '香港银行',
    'Broker': '港美股券商',
    'EUFinance': '欧区金融',
    'Wallet': '跨境钱包',
    'RegionalWallet': '区域钱包',
    'USCrypto': '欧美交易所',
    'Binance': 'Binance',
    'OKX': 'OKX',
    'Bybit': 'Bybit',
    'Gemini': 'Gemini',
    'AITools': '其它AI工具',
    'GitHub': 'GitHub',
    'X': 'X',
    'Talkatone': 'Talkatone',
    'Ecommerce': '跨境电商',
    'GamePlatform': '游戏平台',
}

STEAM_POLICY = {
    'download': 'Steam直连',
    'connection': 'Steam直连',
    'service': 'Steam',
}

SURGE_TO_QX_KIND = {
    'DOMAIN': 'host',
    'DOMAIN-SUFFIX': 'host-suffix',
    'DOMAIN-KEYWORD': 'host-keyword',
    'IP-CIDR': 'ip-cidr',
    'IP-CIDR6': 'ip6-cidr',
    'IP-ASN': 'ip-asn',
}

DOMAIN_RULE_RE = re.compile(r'^(?:host|host-suffix|host-keyword),\s*[^,\s]+,\s*[^,\s]+$')
IP_RULE_RE = re.compile(r'^(?:ip-cidr|ip6-cidr|ip-asn),\s*[^,\s]+,\s*[^,\s]+$')


def convert_domain_rule(rule, policy):
    kind, value = rule.split(',', 1)
    qx_kind = SURGE_TO_QX_KIND.get(kind)
    if qx_kind not in ('host', 'host-suffix', 'host-keyword'):
        raise ValueError(f'Unsupported domain rule kind: {rule!r}')
    return f'{qx_kind}, {value}, {policy}'


def convert_cidr(cidr, policy):
    net = ipaddress.ip_network(cidr, strict=True)
    qx_kind = 'ip6-cidr' if net.version == 6 else 'ip-cidr'
    return f'{qx_kind}, {str(net)}, {policy}'


def parse_curated_surge_list(path, policy):
    """Parse a curated Surge .list file into separate pure-domain and IP QX lines."""
    domain_lines = []
    ip_lines = []
    seen = set()
    for raw in path.read_text(encoding='utf-8').splitlines():
        s = raw.strip()
        if not s or s.startswith('#'):
            continue
        parts = [p.strip() for p in s.split(',')]
        kind = parts[0].upper()
        if kind not in SURGE_TO_QX_KIND or len(parts) < 2:
            raise ValueError(f'{path}: unsupported Surge rule: {raw!r}')
        value = parts[1]
        qx_kind = SURGE_TO_QX_KIND[kind]
        if qx_kind in ('host', 'host-suffix', 'host-keyword'):
            line = f'{qx_kind}, {value}, {policy}'
            if line not in seen:
                seen.add(line)
                domain_lines.append(line)
        elif qx_kind in ('ip-cidr', 'ip6-cidr'):
            line = convert_cidr(value, policy)
            if line not in seen:
                seen.add(line)
                ip_lines.append(line)
        elif qx_kind == 'ip-asn':
            line = f'ip-asn, {value}, {policy}'
            if line not in seen:
                seen.add(line)
                ip_lines.append(line)
    return domain_lines, ip_lines


def render_outputs(root=ROOT):
    outputs = {}

    # 1. All 16 canonical Groups manifests (+ IP files where defined)
    manifests = grp_gen.load_all_manifests(root / 'Groups/manifests')
    for data in manifests:
        name = data['name']
        title = data['title']
        policy = GROUP_POLICY[name]
        lines = [
            HEADER,
            '# =====================================================================\n',
            f'# {title}\n',
            '# Quantumult X 原生纯域名分流规则（opt-parser=false，零 IP / 零 ASN）\n',
            '# =====================================================================\n',
        ]
        for sec_obj in data['sections'].values():
            lines.append(f"\n# --- {sec_obj['label']} ---\n")
            for rule in sec_obj['rules']:
                lines.append(convert_domain_rule(rule, policy) + '\n')
        outputs[Path(f'QuantumultX/Filter/{name}/{name}.list')] = ''.join(lines)

        cidrs = data.get('ipcidr', [])
        if cidrs:
            ip_lines = [
                HEADER,
                '# =====================================================================\n',
                f'# {name} 专属公网 IP 段（置于 NoDnsLeak.list 之后的 IP 规则区）\n',
                '# =====================================================================\n',
            ]
            for cidr in cidrs:
                ip_lines.append(convert_cidr(cidr, policy) + '\n')
            outputs[Path(f'QuantumultX/Filter/{name}/{name}IP.list')] = ''.join(ip_lines)

    # 2. Canonical Meta manifest (Meta.list + MetaIP.list)
    meta_data = meta_gen.load_rules(root / 'Meta/rules.json')
    meta_lines = [
        HEADER,
        '# =====================================================================\n',
        '# Meta 全家桶 Quantumult X 原生纯域名分流规则（零 IP / 零 ASN）\n',
        '# 涵盖 Meta AI / Muse、Facebook、Instagram、Threads、WhatsApp、Messenger、Oculus\n',
        '# =====================================================================\n',
    ]
    for key, label in meta_gen.SECTIONS:
        meta_lines.append(f'\n# --- {label} ---\n')
        for rule in meta_data['sections'][key]:
            meta_lines.append(convert_domain_rule(rule, 'Meta') + '\n')
    outputs[Path('QuantumultX/Filter/Meta/Meta.list')] = ''.join(meta_lines)

    meta_ip_lines = [
        HEADER,
        '# =====================================================================\n',
        '# Meta (AS32934) 官方 IPv4/IPv6 CIDR 段（置于 NoDnsLeak.list 之后的 IP 规则区）\n',
        '# =====================================================================\n',
    ]
    for cidr in meta_data['ipcidr']:
        meta_ip_lines.append(convert_cidr(cidr, 'Meta') + '\n')
    outputs[Path('QuantumultX/Filter/Meta/MetaIP.list')] = ''.join(meta_ip_lines)

    # 3. Canonical Steam manifest (Download / Connection / Service)
    steam_data = steam_gen.load_rules(root / 'Steam/rules.json')
    for category in steam_gen.CATEGORIES:
        cname = category.title()
        policy = STEAM_POLICY[category]
        s_lines = [
            HEADER,
            f'# Steam {cname} Quantumult X 原生纯域名分流规则（目标策略：{policy}）\n',
        ]
        for rule in steam_data[category]:
            s_lines.append(convert_domain_rule(rule, policy) + '\n')
        outputs[Path(f'QuantumultX/Filter/Steam/{cname}.list')] = ''.join(s_lines)

    # 4. Curated AI & Payment lists mirrored from purified Surge lists (strict domain/IP split)
    claude_doms, claude_ips = parse_curated_surge_list(
        root / 'Surge/Ruleset/Claude/anthropic.list', 'Anthropic'
    )
    outputs[Path('QuantumultX/Filter/Claude/Claude.list')] = (
        HEADER
        + '# Claude / Anthropic Quantumult X 原生纯域名分流规则（零 IP / 零宽泛第三方域名）\n'
        + ''.join(line + '\n' for line in claude_doms)
    )
    outputs[Path('QuantumultX/Filter/Claude/ClaudeIP.list')] = (
        HEADER
        + '# Claude / Anthropic (AS399358) IP 段（置于 NoDnsLeak.list 之后的 IP 规则区）\n'
        + ''.join(line + '\n' for line in claude_ips)
    )

    openai_doms, openai_ips = parse_curated_surge_list(
        root / 'Surge/Ruleset/OpenAI/openai.list', 'ChatGPT'
    )
    if openai_ips:
        raise ValueError(f'Unexpected IP entries in OpenAI/openai.list: {openai_ips}')
    outputs[Path('QuantumultX/Filter/OpenAI/OpenAI.list')] = (
        HEADER
        + '# OpenAI / ChatGPT Quantumult X 原生纯域名分流规则（零 IP / 零宽泛第三方域名）\n'
        + ''.join(line + '\n' for line in openai_doms)
    )

    stripe_doms, stripe_ips = parse_curated_surge_list(
        root / 'Surge/Ruleset/Stripe/stripe.list', 'Stripe'
    )
    if stripe_ips:
        raise ValueError(f'Unexpected IP entries in Stripe/stripe.list: {stripe_ips}')
    outputs[Path('QuantumultX/Filter/Stripe/Stripe.list')] = (
        HEADER
        + '# Stripe Quantumult X 原生纯域名分流规则\n'
        + ''.join(line + '\n' for line in stripe_doms)
    )

    # 5. Personal Custom lists (Direct / Proxy / Reject) + Anti-DNS-Leak catch-all
    for fname, policy, desc in (
        ('Direct', 'direct', '个人强制直连 / 误杀白名单'),
        ('Proxy', '自定义代理', '个人强制代理补充（置于分应用规则之后、国内直连之前）'),
        ('Reject', 'reject', '个人强制拦截（反诈 / 异常上报）'),
    ):
        c_doms, c_ips = parse_curated_surge_list(
            root / f'Surge/Ruleset/Custom/{fname}.list', policy
        )
        body = (
            HEADER
            + f'# {desc}（Quantumult X 原生纯域名格式，零 IP / 零 ASN）\n'
            + ''.join(line + '\n' for line in c_doms)
        )
        outputs[Path(f'QuantumultX/Filter/Custom/{fname}.list')] = body
        if fname == 'Reject' and c_ips:
            outputs[Path('QuantumultX/Filter/Custom/RejectIP.list')] = (
                HEADER
                + '# 个人强制拦截 IP（置于 NoDnsLeak.list 之后的 IP 规则区）\n'
                + ''.join(line + '\n' for line in c_ips)
            )
        elif c_ips:
            raise ValueError(f'Unexpected IP entries in Custom/{fname}.list: {c_ips}')

    # Anti-DNS-Leak remote catch-all placed AFTER ChinaMaxNoIP and BEFORE all IP/GeoIP rules.
    # Per official Quantumult X sample.conf: "Pure IP requests won't be matched by the host related rules."
    # Placing this in [filter_remote] (NOT [filter_local]) avoids Issue #251 while catching every
    # uncategorized overseas domain before IP/GeoIP rules can trigger a local DNS lookup.
    outputs[Path('QuantumultX/Filter/Custom/NoDnsLeak.list')] = (
        HEADER
        + '# =====================================================================\n'
        + '# Quantumult X 零 DNS 泄露兜底规则（必须位于所有域名规则之后、所有 IP/GeoIP 规则之前）\n'
        + '# 原理：匹配所有未命中前面精确/国内域名规则的未知域名并直接交远端代理解析，\n'
        + '# 彻底跳过后续 IP/GeoIP 的本地 DNS 解析；纯 IP 连接不命中 host-keyword，\n'
        + '# 仍正常落入下方专属服务 IP / LAN / 国内 IP / GeoIP 规则。\n'
        + '# 放在 [filter_remote] 而非 [filter_local] 可避免官方 Issue #251 抢占远程规则。\n'
        + '# =====================================================================\n'
        + 'host-keyword, ., 漏网之鱼\n'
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
    parser = argparse.ArgumentParser(description='Generate or verify all native Quantumult X filters.')
    parser.add_argument('--check', action='store_true', help='Verify generated QX assets without writing')
    args = parser.parse_args(argv)
    try:
        outputs = render_outputs()
        if args.check:
            stale = check_outputs(outputs)
            if stale:
                print('Missing/stale generated QX assets:\n' + '\n'.join(stale), file=sys.stderr)
                return 1
        else:
            write_outputs(outputs)
    except (OSError, ValueError) as error:
        print(f'QuantumultX rules: {error}', file=sys.stderr)
        return 1
    print(f'QuantumultX rules: {len(outputs)} generated assets ' + ('verified' if args.check else 'written'))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
