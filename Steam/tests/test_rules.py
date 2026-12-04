import copy
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import generate

# Reviewed exception boundary: widening it requires a deliberate evidence/test update.
DOWNLOAD_RULES = {
    'DOMAIN-SUFFIX,steamcontent.com',
    'DOMAIN-SUFFIX,dl.steam.clngaa.com',
    'DOMAIN-SUFFIX,st.dl.bscstorage.net',
    'DOMAIN-SUFFIX,st.dl.eccdnx.com',
    'DOMAIN-SUFFIX,st.dl.pinyuncloud.com',
    'DOMAIN,lv.queniujq.cn',
    'DOMAIN,xz.pphimalayanrt.com',
    'DOMAIN,steamcdn-a.akamaihd.net',
}
AUTH_AND_UI_HOSTS = (
    'steampowered.com', 'api.steampowered.com', 'login.steampowered.com',
    'store.steampowered.com', 'help.steampowered.com', 'checkout.steampowered.com',
    'steamcommunity.com', 'www.steamcommunity.com', 'steamstatic.com',
    'cdn.fastly.steamstatic.com', 'avatars.fastly.steamstatic.com',
    'clan.fastly.steamstatic.com', 'shared.fastly.steamstatic.com',
    'community.steamstatic.com', 'store.steamstatic.com', 'video.fastly.steamstatic.com',
    'steam-chat.com', 'steamgames.com', 'partner.steamgames.com',
    'steamusercontent.com', 'steam.tv', 's.team',
    'steambroadcast.akamaized.net', 'steamcommunity-a.akamaihd.net',
    'steammobile.akamaized.net', 'steamstore-a.akamaihd.net',
    'steamusercontent-a.akamaihd.net', 'steamuserimages-a.akamaihd.net',
    'steamvideo-a.akamaihd.net', 'steamsupport.valvesoftware.com',
)


def parse_asset(path):
    text = path.read_text(encoding='utf-8')
    return [
        line.strip().removeprefix('- ')
        for line in text.splitlines()
        if line.strip() and not line.lstrip().startswith('#') and line != 'payload:'
    ]


def route(data, hostname):
    for category in ('download', 'connection', 'service'):
        if any(generate.matches(rule, hostname) for rule in data[category]):
            return category
    return None


class SteamRulesTests(unittest.TestCase):
    def setUp(self):
        self.data = generate.load_rules()

    def test_manifest_contract_and_no_duplicate_rules(self):
        self.assertIs(type(self.data['version']), int)
        self.assertEqual(self.data['version'], 1)
        rules = [rule for key in generate.CATEGORIES for rule in self.data[key]]
        self.assertEqual(len(rules), len(set(rules)))
        self.assertEqual(set(self.data['download']), DOWNLOAD_RULES)
        self.assertEqual(set(self.data['connection']), generate.CONNECTION_RULES)

    def test_both_clients_equal_canonical_arrays_in_order(self):
        for category in generate.CATEGORIES:
            with self.subTest(category=category):
                name = category.title()
                clash = parse_asset(generate.ROOT / f'Clash/RuleSet/Steam/{name}.yaml')
                surge = parse_asset(generate.ROOT / f'Surge/Ruleset/Steam/{name}.list')
                self.assertEqual(clash, self.data[category])
                self.assertEqual(surge, self.data[category])
        self.assertEqual(generate.check_outputs(generate.render_outputs(self.data)), [])

    def test_authentication_and_static_samples_never_match_direct_exceptions(self):
        for hostname in AUTH_AND_UI_HOSTS:
            with self.subTest(hostname=hostname):
                self.assertEqual(route(self.data, hostname), 'service')
                for category in ('download', 'connection'):
                    self.assertFalse(any(generate.matches(rule, hostname) for rule in self.data[category]))

    def test_narrow_download_exceptions_match(self):
        for rule in DOWNLOAD_RULES:
            kind, domain = rule.split(',')
            with self.subTest(rule=rule):
                self.assertEqual(route(self.data, domain), 'download')
                if kind == 'DOMAIN-SUFFIX':
                    self.assertEqual(route(self.data, 'cache1.' + domain), 'download')
                else:
                    self.assertIsNone(route(self.data, 'unreviewed.' + domain))

    def test_cm_overlap_is_intentional_and_only_connection_overlap(self):
        overlaps = {
            (service, exception)
            for service in self.data['service']
            for category in ('download', 'connection')
            for exception in self.data[category]
            if generate.overlaps(service, exception)
        }
        self.assertEqual(overlaps, {(
            'DOMAIN-SUFFIX,steampowered.com', 'DOMAIN-SUFFIX,cm.steampowered.com'
        )})
        for hostname in ('cm.steampowered.com', 'cm0-ord1.cm.steampowered.com',
                         'steamserver.net', 'cmp1-lax1.steamserver.net'):
            self.assertEqual(route(self.data, hostname), 'connection')
        self.assertEqual(route(self.data, 'cm.steampowered.com.evil.example'), None)
        self.assertEqual(route(self.data, 'notcm.steampowered.com'), 'service')

    def test_no_shared_cdn_parent_or_third_party_site_is_captured(self):
        for hostname in (*generate.SHARED_CDN_ROOTS, 'other.akamaihd.net',
                         'other.bscstorage.net', 'other.pphimalayanrt.com',
                         'other.queniujq.cn', 'steamstat.us', 'steam.list-chat.com',
                         'steamcontent.com.evil.example', 'notsteamcontent.com'):
            with self.subTest(hostname=hostname):
                self.assertIsNone(route(self.data, hostname))
        self.assertTrue(generate.matches('DOMAIN,steamcdn-a.akamaihd.net', 'STEAMCDN-A.AKAMAIHD.NET.'))

    def test_illegal_or_policy_bearing_rules_are_rejected(self):
        for rule in ('IP-CIDR,155.133.224.0/22', 'DOMAIN,example.com,DIRECT',
                     'DOMAIN-SUFFIX,*.example.com', 'DOMAIN,https://example.com',
                     'DOMAIN,example.com:443', 'DOMAIN,UPPER.example.com',
                     'DOMAIN, example.com', 'DOMAIN,example.com.',
                     'DOMAIN,127.0.0.1', 'DOMAIN,example..com',
                     'DOMAIN,-invalid.example.com', 'DOMAIN,' + 'a' * 64 + '.com',
                     'DOMAIN-KEYWORD,steam', None, 1, ''):
            with self.subTest(rule=rule):
                data = copy.deepcopy(self.data)
                data['service'].append(rule)
                with self.assertRaises(ValueError):
                    generate.validate_rules(data)

    def test_invalid_schema_is_rejected(self):
        cases = [[], None, dict(self.data, version=True), dict(self.data, version=2),
                 dict(self.data, version=1.0), dict(self.data, service='not an array')]
        for category in generate.CATEGORIES:
            missing = copy.deepcopy(self.data)
            del missing[category]
            cases.extend([missing, dict(self.data, **{category: []})])
        for data in cases:
            with self.subTest(data=data), self.assertRaises(ValueError):
                generate.validate_rules(data)

    def test_duplicates_redundancy_and_unsafe_overlap_are_rejected(self):
        cases = [
            ('service', self.data['service'][0]),
            ('download', self.data['service'][0]),
            ('service', 'DOMAIN,api.steampowered.com'),
            ('download', 'DOMAIN,api.steampowered.com'),
            ('download', 'DOMAIN-SUFFIX,login.steampowered.com'),
            ('download', 'DOMAIN-SUFFIX,com'),
            ('download', 'DOMAIN-SUFFIX,cm.steampowered.com'),
        ] + [('download', 'DOMAIN-SUFFIX,' + root) for root in generate.SHARED_CDN_ROOTS]
        for category, rule in cases:
            with self.subTest(rule=rule):
                data = copy.deepcopy(self.data)
                data[category].append(rule)
                with self.assertRaises(ValueError):
                    generate.validate_rules(data)
        for category, rule in [('connection', 'DOMAIN,cm.steampowered.com'),
                               ('download', 'DOMAIN-SUFFIX,akamaihd.net')]:
            data = copy.deepcopy(self.data)
            data[category] = [rule]
            with self.assertRaises(ValueError):
                generate.validate_rules(data)

    def test_missing_required_coverage_is_rejected(self):
        for category, rule in [('service', 'DOMAIN-SUFFIX,steamstatic.com'),
                               ('download', 'DOMAIN,steamcdn-a.akamaihd.net')]:
            data = copy.deepcopy(self.data)
            data[category].remove(rule)
            with self.assertRaises(ValueError):
                generate.validate_rules(data)

    def test_duplicate_json_keys_are_rejected(self):
        with self.assertRaises(ValueError):
            generate.unique_keys([('version', 1), ('version', 1)])
        self.assertEqual(generate.unique_keys([('version', 1)]), {'version': 1})

    def test_generator_is_deterministic_and_only_owns_six_outputs(self):
        outputs = generate.render_outputs(self.data)
        expected = {
            Path(f'{directory}/{category.title()}.{suffix}')
            for directory, suffix in [('Clash/RuleSet/Steam', 'yaml'), ('Surge/Ruleset/Steam', 'list')]
            for category in generate.CATEGORIES
        }
        self.assertEqual(set(outputs), expected)
        # Keep all temporary writes inside the owned Rules repository.
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temporary:
            root = Path(temporary)
            self.assertEqual(set(generate.check_outputs(outputs, root)), {str(p) for p in outputs})
            sentinel = root / 'Clash/RuleSet/Steam/Direct.yaml'
            sentinel.parent.mkdir(parents=True)
            sentinel.write_bytes(b'historical compatibility file\r\n')
            generate.write_outputs(outputs, root)
            first = {p: (root / p).read_bytes() for p in outputs}
            self.assertEqual(generate.check_outputs(outputs, root), [])
            generate.write_outputs(outputs, root)
            self.assertEqual(first, {p: (root / p).read_bytes() for p in outputs})
            self.assertEqual(sentinel.read_bytes(), b'historical compatibility file\r\n')
            path = next(iter(outputs))
            (root / path).write_bytes(b'stale\n')
            self.assertEqual(generate.check_outputs(outputs, root), [str(path)])
            self.assertEqual((root / path).read_bytes(), b'stale\n')

    def test_cli_check_is_read_only_and_independent_of_working_directory(self):
        outputs = generate.render_outputs(self.data)
        before = {p: (generate.ROOT / p).read_bytes() for p in outputs}
        result = subprocess.run(
            [sys.executable, '-B', str(generate.ROOT / 'Steam/generate.py'), '--check'],
            cwd=Path(__file__).parent, capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('6 generated assets verified', result.stdout)
        self.assertEqual(before, {p: (generate.ROOT / p).read_bytes() for p in outputs})

    def test_legacy_lists_remain_broad_compatible_and_equal(self):
        clash = parse_asset(generate.ROOT / 'Clash/RuleSet/Extra/Game/Steam.yaml')
        surge = parse_asset(generate.ROOT / 'Surge/Ruleset/Extra/Game/Steam.list')
        self.assertEqual(clash, surge)
        self.assertEqual(len(clash), len(set(clash)))
        self.assertIn('DOMAIN-SUFFIX,steam-chat.com', clash)
        self.assertIn('DOMAIN-SUFFIX,steamcommunity.com', clash)
        self.assertNotIn('DOMAIN-SUFFIX,steam.list-chat.com', clash)
        for rule in ('DOMAIN-SUFFIX,steamstat.us', 'DOMAIN-SUFFIX,steamcontent.com',
                     'DOMAIN,steamcdn-a.akamaihd.net'):
            self.assertIn(rule, clash)


if __name__ == '__main__':
    unittest.main()
