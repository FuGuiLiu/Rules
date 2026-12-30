import copy
import ipaddress
import re
import sys
import unittest
from pathlib import Path
import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from AdBlock import generate as ad_gen
from Groups import generate as grp_gen
from Meta import generate as meta_gen
from Steam import generate as steam_gen


class AdBlockRulesSafetyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.manifests = ad_gen.load_all_manifests()
        cls.outputs = ad_gen.render_outputs(cls.manifests)
        cls.allow_rules = [
            r
            for m in cls.manifests if m['target'] == 'allow'
            for sec in m['sections'].values()
            for r in sec['rules']
        ]
        cls.block_rules = [
            r
            for m in cls.manifests if m['target'] == 'block'
            for sec in m['sections'].values()
            for r in sec['rules']
        ]
        cls.httpdns_nets = [
            ipaddress.ip_network(cidr, strict=True)
            for m in cls.manifests if m['target'] == 'httpdns-ip'
            for sec in m['sections'].values()
            for cidr in sec['ipcidr']
        ]

    def test_generated_assets_are_up_to_date(self):
        self.assertEqual(ad_gen.check_outputs(self.outputs), [])

    def test_all_generated_clash_yamls_parse_cleanly(self):
        for rel, content in self.outputs.items():
            if rel.suffix == '.yaml':
                doc = yaml.safe_load(content)
                self.assertIsInstance(doc, dict, rel)
                self.assertIsInstance(doc.get('payload'), list, rel)
                self.assertGreater(len(doc['payload']), 0, rel)

    def test_domain_outputs_contain_zero_ip_rules(self):
        for rel in (
            Path('Surge/Ruleset/AdBlock/Allow.list'),
            Path('Surge/Ruleset/AdBlock/Block.list'),
            Path('Clash/RuleSet/AdBlock/Allow.yaml'),
            Path('Clash/RuleSet/AdBlock/Block.yaml'),
            Path('QuantumultX/Filter/AdBlock/Allow.list'),
            Path('QuantumultX/Filter/AdBlock/Block.list'),
        ):
            text = self.outputs[rel]
            self.assertNotRegex(text, r'(?im)^\s*(?:-\s*)?(?:IP-CIDR|IP-CIDR6|IP-ASN|GEOIP|ip-cidr|ip6-cidr|ip-asn),', rel)

    def test_surge_ip_output_always_uses_no_resolve(self):
        text = self.outputs[Path('Surge/Ruleset/AdBlock/HttpDnsIP.list')]
        ip_lines = [l.strip() for l in text.splitlines() if l.strip() and not l.strip().startswith('#')]
        self.assertGreater(len(ip_lines), 0)
        for line in ip_lines:
            self.assertTrue(line.endswith(',no-resolve'), f'Missing no-resolve: {line}')

    def test_qx_native_three_column_syntax(self):
        dom_re = re.compile(r'^(?:host|host-suffix),\s*[^,\s]+,\s*(?:direct|reject)$')
        ip_re = re.compile(r'^(?:ip-cidr|ip6-cidr),\s*[^,\s]+,\s*reject$')
        for rel, pat in (
            (Path('QuantumultX/Filter/AdBlock/Allow.list'), dom_re),
            (Path('QuantumultX/Filter/AdBlock/Block.list'), dom_re),
            (Path('QuantumultX/Filter/AdBlock/HttpDnsIP.list'), ip_re),
        ):
            lines = [l.strip() for l in self.outputs[rel].splitlines() if l.strip() and not l.strip().startswith('#')]
            self.assertGreater(len(lines), 0, rel)
            for line in lines:
                self.assertRegex(line, pat, f'{rel}: invalid QX line: {line}')

    def test_core_business_domains_never_false_positive(self):
        safe_domains = [
            'www.baidu.com', 'weixin.qq.com', 'wx.qq.com', 'mmbiz.qpic.cn',
            'www.taobao.com', 'www.tmall.com', 'www.alipay.com', 'www.jd.com', 'img2.360buyimg.com',
            'www.douyin.com', 'tnc3-aliec2.bytedance.com', 'edith.xiaohongshu.com',
            'api.bilibili.com', 'upos-sz-staticcos.bilivideo.com', 'www.zhihu.com', 'www.weibo.com',
            'www.meituan.com', 'www.quark.cn', 'safebrowsing.urlsec.qq.com',
            'gateway.icloud.com', 'push.apple.com', 'captive.apple.com',
            'chatgpt.com', 'api.openai.com', 'chatgpt.livekit.cloud', 'claude.ai', 'gemini.google.com',
            'github.com', 'raw.githubusercontent.com', 'www.google.com', 'www.youtube.com',
            'steampowered.com', 'steamcommunity.com', 'steamcontent.com',
            'gameviewer.com', 'api.gameviewer.com', 'sig-3303-g.nrd.nie.163.com', 'link.netease.im',
            'abchina.com.cn', 'ccb.com', 'hsbc.com.hk', 'bank.za.group',
            'dns.alidns.com', 'doh.pub',
        ]
        for host in safe_domains:
            for rule in self.block_rules:
                self.assertFalse(ad_gen.matches(rule, host), f'Block rule {rule} falsely matched safe domain {host}')

    def test_expected_ads_and_httpdns_blocked(self):
        must_block = [
            'splash.quark.cn', 'adx.zuoyebang.com', 'df.tanx.com', 'lf-ad-ies.bytecdn.cn',
            'mum.alibabachengdun.net', 'ddplus.meituan.net', 'ad-evods.tianya.tv',
            'cdndns.kwd.inkuai.com', 'httpdns.immomo.com',
        ]
        for host in must_block:
            self.assertTrue(any(ad_gen.matches(r, host) for r in self.block_rules), f'Block missed {host}')

        for ip_str in ('203.107.1.33', '119.29.29.98', '180.76.76.200', '59.111.239.61', '115.236.121.51'):
            ip = ipaddress.ip_address(ip_str)
            self.assertTrue(any(ip in net for net in self.httpdns_nets), f'HttpDnsIP missed {ip_str}')

        for safe_dns in ('223.5.5.5', '223.6.6.6', '119.29.29.29', '1.12.12.12', '120.53.53.53', '180.76.76.76'):
            ip = ipaddress.ip_address(safe_dns)
            self.assertFalse(any(ip in net for net in self.httpdns_nets), f'HttpDnsIP blocked safe DNS {safe_dns}')

    def test_zero_overlap_with_canonical_service_rulesets(self):
        other_rules = []
        for m in grp_gen.load_all_manifests():
            for sec in m['sections'].values():
                for r in sec['rules']:
                    other_rules.append((m['name'], r))
        meta_doc = meta_gen.load_rules()
        for sec in meta_doc['sections'].values():
            rules = sec if isinstance(sec, list) else sec.get('rules', [])
            for r in rules:
                if isinstance(r, str) and r.startswith(('DOMAIN,', 'DOMAIN-SUFFIX,')):
                    other_rules.append(('Meta', r))
        steam_doc = steam_gen.load_rules()
        for cat in ('download', 'connection', 'service'):
            for r in steam_doc[cat]:
                other_rules.append(('Steam', r))
        for label, rel in (
            ('OpenAI', 'Surge/Ruleset/OpenAI/openai.list'),
            ('Claude', 'Surge/Ruleset/Claude/anthropic.list'),
            ('Custom/Direct', 'Surge/Ruleset/Custom/Direct.list'),
        ):
            for raw in (ROOT / rel).read_text(encoding='utf-8').splitlines():
                s = raw.strip()
                if s and not s.startswith('#') and s.startswith(('DOMAIN,', 'DOMAIN-SUFFIX,')):
                    other_rules.append((label, s))

        for br in self.block_rules:
            for label, orule in other_rules:
                self.assertFalse(
                    ad_gen.overlaps(br, orule),
                    f'AdBlock rule {br} overlaps with {label}:{orule}',
                )

    def test_negative_validation_catches_dangerous_rules(self):
        bad_root = {
            'version': 1, 'category': 'splash', 'target': 'block', 'title': 't',
            'sections': {'x': {'label': 'x', 'rules': ['DOMAIN-SUFFIX,qq.com']}},
        }
        with self.assertRaises(ValueError):
            ad_gen.validate_manifest(bad_root, 'bad.json')

        bad_dns_ip = {
            'version': 1, 'category': 'httpdns-ip', 'target': 'httpdns-ip', 'title': 't',
            'sections': {'x': {'label': 'x', 'ipcidr': ['119.29.29.29/32']}},
        }
        with self.assertRaises(ValueError):
            ad_gen.validate_manifest(bad_dns_ip, 'bad_ip.json')

        bad_private_ip = {
            'version': 1, 'category': 'httpdns-ip', 'target': 'httpdns-ip', 'title': 't',
            'sections': {'x': {'label': 'x', 'ipcidr': ['192.168.31.1/32']}},
        }
        with self.assertRaises(ValueError):
            ad_gen.validate_manifest(bad_private_ip, 'bad_priv.json')

        bad_mixed = {
            'version': 1, 'category': 'splash', 'target': 'block', 'title': 't',
            'sections': {'x': {'label': 'x', 'rules': ['DOMAIN,ad.example.com'], 'ipcidr': ['203.107.1.1/32']}},
        }
        with self.assertRaises(ValueError):
            ad_gen.validate_manifest(bad_mixed, 'bad_mixed.json')


if __name__ == '__main__':
    unittest.main()
