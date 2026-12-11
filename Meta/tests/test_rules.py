import copy
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from Meta import generate as meta_gen


class MetaRuleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = meta_gen.load_rules()
        cls.outputs = meta_gen.render_outputs(cls.data)
        cls.all_domain_rules = [
            rule
            for key in meta_gen.SECTION_KEYS
            for rule in cls.data['sections'][key]
        ]

    def match_any(self, hostname):
        return any(meta_gen.matches(rule, hostname) for rule in self.all_domain_rules)

    def test_generated_assets_up_to_date(self):
        self.assertEqual(meta_gen.check_outputs(self.outputs), [])

    def test_canonical_ecosystem_samples_match(self):
        must_match = [
            # Core / Auth / Accounts / Quest
            'www.meta.com',
            'meta.me',
            'auth.meta.com',
            'accountscenter.meta.com',
            'ai.meta.com',
            'aidemos.meta.com',
            'horizon.meta.com',
            'enterprise.atmeta.com',
            'store-analytics.atmeta.com',
            # Muse / Meta AI / Vibes / Llama
            'muse.ai',
            'api.muse.ai',
            'production.museai.com',
            'meta.ai',
            'api.meta.ai',
            'agent.meta.ai',
            'dev.meta.ai',
            'research.meta.ai',
            'edge-chat.meta.ai',
            'gateway.meta.ai',
            'cf.metaaiusercontent.com',
            'h.metaaiusercontent.com',
            'hatch.metaaivm.com',
            'cf.ecto1usercontent.com',
            's.ecto1usercontent.com',
            'app1.meta-agents-apps.workers.dev',
            'd2wd4rtwmj1kpu.cloudfront.net',
            'vibes.ai',
            'llama.com',
            # Facebook / Messenger
            'www.facebook.com',
            'facebook.de',
            'facebook.co.uk',
            'developers.facebook.com',
            'connect.facebook.net',
            'about.fb.com',
            'fb.me',
            'fb.watch',
            'scontent.xx.fbcdn.net',
            'nest-static.fbcdn.net',
            'fbcdn-a.akamaihd.net',
            'lookaside.fbsbx.com',
            'www.messenger.com',
            'm.me',
            # Instagram / Threads
            'www.instagram.com',
            'graph.instagram.com',
            'static.cdninstagram.com',
            'instagr.am',
            'ig.me',
            'www.threads.com',
            'www.threads.net',
            # WhatsApp
            'web.whatsapp.com',
            'static.whatsapp.net',
            'wa.me',
            'meta-ohttp-relay-prod.fastly-edge.com',
            'meta.privacy-gateway.cloudflare.com',
            'whatsapp-api.arkoselabs.com',
            # Oculus / XR
            'www.oculus.com',
            'scontent.oculuscdn.com',
            'ocul.us',
            'www.mapillary.com',
        ]
        for host in must_match:
            self.assertTrue(self.match_any(host), f'Expected Meta rules to match {host}')

    def test_unrelated_and_shared_third_party_hosts_do_not_match(self):
        must_not_match = [
            'js.stripe.com',
            'api.stripe.com',
            'm.stripe.network',
            'client-api.arkoselabs.com',
            'other.cloudfront.net',
            'other.workers.dev',
            'other.fastly-edge.com',
            'www.cloudflare.com',
            'steamcdn-a.akamaihd.net',
            'www.google.com',
            'fonts.googleapis.com',
            'www.youtube.com',
            'api.openai.com',
            'claude.ai',
            'www.bybit.com',
            'react.dev',
            'reactjs.org',
            'fbidb.io',
            'example.com',
        ]
        for host in must_not_match:
            self.assertFalse(self.match_any(host), f'Meta rules must NOT match {host}')

    def test_domain_files_are_pure_non_ip_and_policy_free(self):
        clash_text = self.outputs[Path('Clash/RuleSet/Meta/Meta.yaml')]
        surge_text = self.outputs[Path('Surge/Ruleset/Meta/Meta.list')]
        clash_rules = [
            line.strip()[2:].strip()
            for line in clash_text.splitlines()
            if line.strip().startswith('- ')
        ]
        surge_rules = [
            line.strip()
            for line in surge_text.splitlines()
            if line.strip() and not line.lstrip().startswith('#')
        ]
        self.assertEqual(clash_rules, self.all_domain_rules)
        self.assertEqual(surge_rules, self.all_domain_rules)
        for rule in clash_rules:
            kind, value = rule.split(',')
            self.assertIn(kind, ('DOMAIN', 'DOMAIN-SUFFIX'))
            self.assertTrue(value and ',' not in value)

    def test_ip_files_have_no_resolve_in_surge_and_exact_parity(self):
        clash_ip = self.outputs[Path('Clash/RuleSet/Meta/MetaIP.yaml')]
        surge_ip = self.outputs[Path('Surge/Ruleset/Meta/MetaIP.list')]
        clash_cidrs = [
            line.strip()[2:].strip().strip("'")
            for line in clash_ip.splitlines()
            if line.strip().startswith('- ')
        ]
        surge_lines = [
            line.strip()
            for line in surge_ip.splitlines()
            if line.strip() and not line.lstrip().startswith('#')
        ]
        self.assertEqual(clash_cidrs, self.data['ipcidr'])
        self.assertEqual(len(surge_lines), len(self.data['ipcidr']))
        for line, cidr in zip(surge_lines, self.data['ipcidr']):
            expected_kind = 'IP-CIDR6' if ':' in cidr else 'IP-CIDR'
            self.assertEqual(line, f'{expected_kind},{cidr},no-resolve')

    def test_no_overlap_with_other_personal_surge_rulesets(self):
        other_files = [
            ROOT / 'Surge/Ruleset/Claude/anthropic.list',
            ROOT / 'Surge/Ruleset/OpenAI/openai.list',
            ROOT / 'Surge/Ruleset/Bybit/bybit.list',
            ROOT / 'Surge/Ruleset/Stripe/stripe.list',
            ROOT / 'Surge/Ruleset/Custom/Direct.list',
            ROOT / 'Surge/Ruleset/Custom/Reject.list',
        ]
        for path in other_files:
            for raw in path.read_text(encoding='utf-8').splitlines():
                line = raw.strip()
                if not line or line.startswith('#'):
                    continue
                parts = line.split(',')
                if parts[0] not in ('DOMAIN', 'DOMAIN-SUFFIX'):
                    continue
                other_rule = f'{parts[0]},{parts[1]}'
                for meta_rule in self.all_domain_rules:
                    self.assertFalse(
                        meta_gen.overlaps(meta_rule, other_rule),
                        f'Conflict between Meta ({meta_rule}) and {path.name} ({other_rule})',
                    )

    def test_validation_rejects_bad_inputs(self):
        bad_shared = copy.deepcopy(self.data)
        bad_shared['sections']['ai_muse'].append('DOMAIN-SUFFIX,stripe.com')
        with self.assertRaises(ValueError):
            meta_gen.validate_rules(bad_shared)

        bad_overlap = copy.deepcopy(self.data)
        bad_overlap['sections']['ai_muse'].append('DOMAIN-SUFFIX,ai.meta.com')
        with self.assertRaises(ValueError):
            meta_gen.validate_rules(bad_overlap)

        bad_private_ip = copy.deepcopy(self.data)
        bad_private_ip['ipcidr'].append('10.0.0.0/8')
        with self.assertRaises(ValueError):
            meta_gen.validate_rules(bad_private_ip)

    def test_generation_scope_and_idempotence(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            meta_gen.write_outputs(self.outputs, root=tmp_root)
            self.assertEqual(meta_gen.check_outputs(self.outputs, root=tmp_root), [])
            created = sorted(
                str(p.relative_to(tmp_root)).replace('\\', '/')
                for p in tmp_root.rglob('*')
                if p.is_file()
            )
            self.assertEqual(
                created,
                [
                    'Clash/RuleSet/Meta/Meta.yaml',
                    'Clash/RuleSet/Meta/MetaIP.yaml',
                    'Surge/Ruleset/Meta/Meta.list',
                    'Surge/Ruleset/Meta/MetaIP.list',
                ],
            )


if __name__ == '__main__':
    unittest.main()
