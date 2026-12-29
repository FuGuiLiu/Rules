import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from Groups import generate as grp_gen
from Meta import generate as meta_gen
from Steam import generate as steam_gen
from QuantumultX import generate as qx_gen


class QuantumultXRulesTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.outputs = qx_gen.render_outputs(ROOT)

    def test_generated_assets_are_up_to_date(self):
        self.assertEqual(qx_gen.check_outputs(self.outputs, ROOT), [])

    def test_exact_expected_output_count_and_names(self):
        # 16 Groups domain + 2 Groups IP (HKBankIP, TalkatoneIP)
        # + 2 Meta (Meta, MetaIP) + 3 Steam (Download, Connection, Service)
        # + 4 AI/Pay (Claude, ClaudeIP, OpenAI, Stripe)
        # + 5 Custom (Direct, Proxy, Reject, RejectIP, NoDnsLeak)
        # = 32 native QX filter files
        self.assertEqual(len(self.outputs), 32)
        for rel in (
            'QuantumultX/Filter/HKBank/HKBank.list',
            'QuantumultX/Filter/HKBank/HKBankIP.list',
            'QuantumultX/Filter/EUFinance/EUFinance.list',
            'QuantumultX/Filter/RegionalWallet/RegionalWallet.list',
            'QuantumultX/Filter/USCrypto/USCrypto.list',
            'QuantumultX/Filter/Bybit/Bybit.list',
            'QuantumultX/Filter/Meta/Meta.list',
            'QuantumultX/Filter/Meta/MetaIP.list',
            'QuantumultX/Filter/Steam/Download.list',
            'QuantumultX/Filter/Steam/Connection.list',
            'QuantumultX/Filter/Steam/Service.list',
            'QuantumultX/Filter/Claude/Claude.list',
            'QuantumultX/Filter/Claude/ClaudeIP.list',
            'QuantumultX/Filter/OpenAI/OpenAI.list',
            'QuantumultX/Filter/Stripe/Stripe.list',
            'QuantumultX/Filter/Custom/Direct.list',
            'QuantumultX/Filter/Custom/Proxy.list',
            'QuantumultX/Filter/Custom/Reject.list',
            'QuantumultX/Filter/Custom/RejectIP.list',
            'QuantumultX/Filter/Custom/NoDnsLeak.list',
        ):
            self.assertIn(Path(rel), self.outputs)

    def test_strict_native_qx_syntax_and_domain_ip_separation(self):
        for rel, content in self.outputs.items():
            is_ip = rel.name.endswith('IP.list')
            rules = [
                line.strip() for line in content.splitlines()
                if line.strip() and not line.lstrip().startswith('#')
            ]
            if rel.name != 'Proxy.list':
                self.assertGreater(len(rules), 0, f'Empty QX filter: {rel}')
            for rule in rules:
                self.assertNotIn('no-resolve', rule, f'QX must not contain Surge no-resolve: {rel}: {rule}')
                self.assertFalse(rule.startswith(('DOMAIN,', 'DOMAIN-SUFFIX,', 'DOMAIN-KEYWORD,')), f'Surge syntax leaked into {rel}: {rule}')
                if is_ip:
                    self.assertRegex(rule, qx_gen.IP_RULE_RE, f'Invalid QX IP rule in {rel}: {rule}')
                else:
                    self.assertRegex(rule, qx_gen.DOMAIN_RULE_RE, f'Invalid QX domain rule in {rel}: {rule}')

    def test_parity_with_groups_meta_and_steam_manifests(self):
        # Groups parity
        for m in grp_gen.load_all_manifests(ROOT / 'Groups/manifests'):
            name = m['name']
            expected_doms = [r.split(',')[1] for sec in m['sections'].values() for r in sec['rules']]
            qx_lines = [
                l.strip() for l in self.outputs[Path(f'QuantumultX/Filter/{name}/{name}.list')].splitlines()
                if l.strip() and not l.lstrip().startswith('#')
            ]
            actual_doms = [l.split(',')[1].strip() for l in qx_lines]
            self.assertEqual(actual_doms, expected_doms, f'Domain drift in {name}')
            if m.get('ipcidr'):
                qx_ips = [
                    l.split(',')[1].strip()
                    for l in self.outputs[Path(f'QuantumultX/Filter/{name}/{name}IP.list')].splitlines()
                    if l.strip() and not l.lstrip().startswith('#')
                ]
                self.assertEqual(qx_ips, m['ipcidr'], f'IP drift in {name}IP')

        # Meta parity
        meta_data = meta_gen.load_rules(ROOT / 'Meta/rules.json')
        expected_meta = [r.split(',')[1] for k in meta_gen.SECTION_KEYS for r in meta_data['sections'][k]]
        actual_meta = [
            l.split(',')[1].strip()
            for l in self.outputs[Path('QuantumultX/Filter/Meta/Meta.list')].splitlines()
            if l.strip() and not l.lstrip().startswith('#')
        ]
        self.assertEqual(actual_meta, expected_meta)

        # Steam parity
        steam_data = steam_gen.load_rules(ROOT / 'Steam/rules.json')
        for cat in steam_gen.CATEGORIES:
            expected_s = [r.split(',')[1] for r in steam_data[cat]]
            actual_s = [
                l.split(',')[1].strip()
                for l in self.outputs[Path(f'QuantumultX/Filter/Steam/{cat.title()}.list')].splitlines()
                if l.strip() and not l.lstrip().startswith('#')
            ]
            self.assertEqual(actual_s, expected_s)

    def test_bybit_includes_eu_and_claude_openai_are_purified(self):
        bybit_txt = self.outputs[Path('QuantumultX/Filter/Bybit/Bybit.list')]
        self.assertIn('host-suffix, bybit.eu, Bybit', bybit_txt)
        self.assertIn('host-suffix, bybit.com, Bybit', bybit_txt)

        claude_txt = self.outputs[Path('QuantumultX/Filter/Claude/Claude.list')]
        for bad in ('sift', 'sentry.io', 'intercom.io', 'datadog', 'statsig', 'ip-asn', 'ip-cidr'):
            self.assertNotIn(bad, claude_txt.lower())

        openai_txt = self.outputs[Path('QuantumultX/Filter/OpenAI/OpenAI.list')]
        for bad in ('challenges.cloudflare.com', 'auth0.com', 'identrust', 'intercom', 'host-keyword, openai'):
            self.assertNotIn(bad, openai_txt.lower())
        self.assertEqual([line for line in openai_txt.splitlines() if 'arkoselabs' in line.lower()],
                         ['host, openai-api.arkoselabs.com, ChatGPT'])
        self.assertIn('host, chatgpt.com.cdn.cloudflare.net, ChatGPT', openai_txt)
        self.assertIn('host-suffix, openaifoundation.org, ChatGPT', openai_txt)
        self.assertIn('host-suffix, chatgpt.com, ChatGPT', openai_txt)
        self.assertIn('host-suffix, chat.com, ChatGPT', openai_txt)

    def test_generation_idempotence_in_temp_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            qx_gen.write_outputs(self.outputs, root=tmp_root)
            self.assertEqual(qx_gen.check_outputs(self.outputs, root=tmp_root), [])


if __name__ == '__main__':
    unittest.main()
