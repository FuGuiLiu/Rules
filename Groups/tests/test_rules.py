import copy
import sys
import tempfile
import unittest
from pathlib import Path
import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from Groups import generate as grp_gen


class GroupRulesSafetyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.manifests = grp_gen.load_all_manifests()
        cls.outputs = grp_gen.render_outputs(cls.manifests)
        cls.by_name = {m['name']: m for m in cls.manifests}
        cls.rules_by_group = {
            m['name']: [r for sec in m['sections'].values() for r in sec['rules']]
            for m in cls.manifests
        }

    def match_group(self, group_name, host):
        return any(grp_gen.matches(r, host) for r in self.rules_by_group[group_name])

    def match_any_group(self, host):
        return [name for name in self.rules_by_group if self.match_group(name, host)]

    def test_generated_assets_are_up_to_date(self):
        self.assertEqual(grp_gen.check_outputs(self.outputs), [])

    def test_all_generated_clash_yamls_parse_cleanly(self):
        for rel, content in self.outputs.items():
            if rel.suffix == '.yaml':
                doc = yaml.safe_load(content)
                self.assertIsInstance(doc, dict, rel)
                self.assertIsInstance(doc.get('payload'), list, rel)
                self.assertGreater(len(doc['payload']), 0, rel)

    def test_hkbank_user_nine_banks_and_safety_boundaries(self):
        must_match = [
            'www.bochk.com', 'its.bochk.com', 'www.boccc.com.hk', 'www.boci.com.hk',
            'www.icbcasia.com', 'myebankasia.icbc.com.cn', 'corpebankasia.icbc.com.cn',
            'bank.za.group', 'cdn.zaticdn.com', 'webmon-prd.zajourney.com', 'www.zainvest.group',
            'www.hangseng.com', 'e-banking1.hangseng.com',
            'www.hsbc.com.hk', 'hk.hsbc.com', 'cloud1.vv1865.com', 'hsbc.edge.sdk.awswaf.com',
            'www.elebank.com', 'api.platform.elebank.com', 'www.airstarbank.com',
            'www.paob.com.hk', 'www.pingandb.com',
            'www.antbank.hk', 'antbank-cdn.marmot-cloud.com',
            'www.alipayhk.com', 'render.alipay.hk', 'alipayhk.co', 'basement-hk.alipay.com',
            'www.mox.com', 'www.welab.bank', 'www.dbs.com.hk', 'www.ocbc.com.hk',
        ]
        for host in must_match:
            self.assertTrue(self.match_group('HKBank', host), f'HKBank missed {host}')

        # Mainland banks / Alipay / Global parent domains MUST NOT be hijacked by HKBank!
        must_not_match = [
            'www.icbc.com.cn', 'www.bankofchina.com', 'www.boc.cn', 'www.ccb.com',
            'www.abchina.com.cn', 'www.alipay.com', 'gw.alipayobjects.com',
            'www.pingan.com', 'www.hsbc.com', 'www.sc.com', 'internet.ocbc.com',
            'appsflyersdk.com', 'crashlytics.com', 'tealiumiq.com',
        ]
        for host in must_not_match:
            self.assertFalse(self.match_group('HKBank', host), f'HKBank falsely captured {host}')

    def test_broker_wallet_gemini_aitools_x_ecommerce_gameplatform_samples(self):
        samples = {
            'Broker': [
                'www.futuhk.com', 'static.futunn.com', 'www.moomoo.com',
                'longbridge.hk', 'api.lbkrs.com', 'www.interactivebrokers.com.hk',
                'www.ibkr.com', 'www.itiger.com', 'client.schwab.com', 'www.hstong.com', 'www.webull.com',
            ],
            'Wallet': [
                'wise.com', 'transferwise.com', 'www.revolut.com', 'internet.ocbc.com',
                'n26.com', 'www.redotpay.com', 'infini.money', 'pokepay.cc', 'www.payoneer.com',
            ],
            'Gemini': [
                'gemini.google.com', 'aistudio.google.com', 'ai.studio',
                'generativelanguage.googleapis.com', 'antigravity-pa.googleapis.com',
                'antigravity.google', 'notebooklm.google.com', 'cloudcode-pa.googleapis.com',
            ],
            'AITools': [
                'www.perplexity.ai', 'api.cursor.sh', 'www.cursor.com', 'windsurf.com',
                'kiro.dev', 'huggingface.co', 'openrouter.ai', 'poe.com', 'manus.im',
            ],
            'X': [
                'x.com', 'twitter.com', 'pbs.twimg.com', 't.co', 'grok.com', 'api.x.ai',
            ],
            'Ecommerce': [
                'www.amazon.com', 'www.amazon.co.jp', 'm.media-amazon.com', 'www.ebay.com', 'i.ebayimg.com',
            ],
            'GamePlatform': [
                'store.epicgames.com', 'us.battle.net', 'www.nintendo.co.jp',
                'store.playstation.com', 'www.xboxlive.com', 'www.ea.com', 'auth.riotgames.com',
            ],
        }
        for group, hosts in samples.items():
            for host in hosts:
                self.assertEqual(self.match_any_group(host), [group], f'{host} matched {self.match_any_group(host)}')

    def test_unrelated_shared_and_steam_hosts_never_match(self):
        must_not = [
            's3.amazonaws.com', 'd123.cloudfront.net', 'www.cloudflare.com',
            'www.google.com', 'mail.google.com', 'www.youtube.com', 'www.apple.com',
            'store.steampowered.com', 'steamcommunity.com', 'cache1.steamcontent.com',
            'api.openai.com', 'claude.ai', 'www.facebook.com', 'muse.ai',
            'js.stripe.com', 'www.bybit.com', 'www.binance.com', 'www.okx.com',
        ]
        for host in must_not:
            self.assertEqual(self.match_any_group(host), [], f'Unexpected match for {host}: {self.match_any_group(host)}')

    def test_zero_overlap_with_all_other_personal_rulesets(self):
        external_lists = [
            ROOT / 'Surge/Ruleset/Meta/Meta.list',
            ROOT / 'Surge/Ruleset/Steam/Service.list',
            ROOT / 'Surge/Ruleset/Steam/Download.list',
            ROOT / 'Surge/Ruleset/Steam/Connection.list',
            ROOT / 'Surge/Ruleset/Claude/anthropic.list',
            ROOT / 'Surge/Ruleset/OpenAI/openai.list',
            ROOT / 'Surge/Ruleset/Bybit/bybit.list',
            ROOT / 'Surge/Ruleset/Stripe/stripe.list',
            ROOT / 'Surge/Ruleset/Custom/Direct.list',
            ROOT / 'Surge/Ruleset/Custom/Reject.list',
            ROOT / 'Surge/Ruleset/Talkatone/talkatone-direct.list',
            ROOT / 'Surge/Ruleset/Talkatone/talkatone-proxy.list',
        ]
        for ext_path in external_lists:
            for raw in ext_path.read_text(encoding='utf-8').splitlines():
                line = raw.strip()
                if not line or line.startswith('#'):
                    continue
                parts = line.split(',')
                if parts[0] not in ('DOMAIN', 'DOMAIN-SUFFIX'):
                    continue
                ext_rule = f'{parts[0]},{parts[1]}'
                for group_name, rules in self.rules_by_group.items():
                    for r in rules:
                        self.assertFalse(
                            grp_gen.overlaps(r, ext_rule),
                            f'Conflict: {group_name}:{r} overlaps {ext_path.name}:{ext_rule}',
                        )

    def test_non_ip_and_no_resolve_invariants(self):
        for rel, content in self.outputs.items():
            is_ip = rel.name.endswith(('IP.yaml', 'IP.list', '-ip.list'))
            for raw in content.splitlines():
                line = raw.strip()
                if not line or line.startswith('#') or line == 'payload:':
                    continue
                if not is_ip:
                    if rel.suffix == '.yaml':
                        self.assertTrue(line.startswith(('- DOMAIN,', '- DOMAIN-SUFFIX,')), f'{rel}: {line}')
                    else:
                        self.assertTrue(line.startswith(('DOMAIN,', 'DOMAIN-SUFFIX,')), f'{rel}: {line}')
                elif rel.suffix == '.list':
                    self.assertTrue(line.startswith(('IP-CIDR,', 'IP-CIDR6,')), f'{rel}: {line}')
                    self.assertTrue(line.endswith(',no-resolve'), f'{rel} missing no-resolve: {line}')

    def test_validation_rejects_forbidden_shared_roots(self):
        bad = copy.deepcopy(self.by_name['HKBank'])
        bad['sections']['hsbc_hk']['rules'].append('DOMAIN-SUFFIX,alipay.com')
        with self.assertRaises(ValueError):
            grp_gen.validate_manifest(bad, 'hkbank.json')

    def test_generation_idempotence_in_temp_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            grp_gen.write_outputs(self.outputs, root=tmp_root)
            self.assertEqual(grp_gen.check_outputs(self.outputs, root=tmp_root), [])


if __name__ == '__main__':
    unittest.main()
