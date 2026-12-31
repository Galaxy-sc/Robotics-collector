import os, sys, unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'alerts'))
import robot_risks as rr

CATALOG = [
    {'id': 'unitree-g1', 'name': 'Unitree G1', 'aliases': ['unitree g1', 'g1 edu'],
     'uses': ['Unitree', 'ROS 2 / Fast DDS']},
    {'id': 'unitree-go2', 'name': 'Unitree Go2', 'aliases': ['unitree go2'], 'uses': ['Unitree']},
    {'id': 'robot-vacuum', 'name': 'ECOVACS Deebot', 'aliases': ['deebot'], 'uses': []},
]


class RobotMapTest(unittest.TestCase):
    def test_named_match_wins_over_component(self):
        records = {'CVE-1': {'id': 'CVE-1', 'title': 'Unitree G1 EDU RCE via DDS',
                             'summary': '', 'products': ['Unitree', 'ROS 2 / Fast DDS']}}
        out = rr.map_records(CATALOG, records)
        by_robot = {h['robot']: h for h in out['CVE-1']}
        self.assertEqual(by_robot['unitree-g1'], {'robot': 'unitree-g1', 'match': 'named', 'why': 'Unitree G1'})
        self.assertEqual(by_robot['unitree-go2']['match'], 'uses')

    def test_component_match_is_possible_for_robots_without_a_name(self):
        records = {'CVE-2': {'id': 'CVE-2', 'title': 'Fast DDS buffer overflow', 'summary': '',
                             'products': ['ROS 2 / Fast DDS']}}
        out = rr.map_records(CATALOG, records)
        self.assertEqual([(h['robot'], h['match']) for h in out['CVE-2']], [('unitree-g1', 'uses')])

    def test_vendor_plus_short_model_names_every_listed_robot(self):
        catalog = [
            {'id': f'unitree-{m}', 'name': f'Unitree {m.upper()}', 'aliases': [f'unitree {m}'],
             'vendor_terms': ['unitree'], 'short_aliases': [m], 'uses': []}
            for m in ('go2', 'g1', 'h1', 'b2')
        ]
        record = {'id': 'CVE-9', 'products': [], 'title':
                  'Unitree Go2, G1, H1, and B2 devices through 2025-09-20 allow root OS command injection'}
        out = rr.map_records(catalog, {'CVE-9': record})['CVE-9']
        named = sorted(h['robot'] for h in out if h['match'] == 'named')
        self.assertEqual(named, ['unitree-b2', 'unitree-g1', 'unitree-go2', 'unitree-h1'])

    def test_unmatched_record_gets_ai_guess_with_mark(self):
        records = {'CVE-3': {'id': 'CVE-3', 'title': 'Vacuum firmware key', 'summary': '', 'products': []},
                   'CVE-4': {'id': 'CVE-4', 'title': 'Something else', 'summary': '', 'products': []}}
        guesses = {'items': {
            'CVE-3': {'mark': rr.mark_of(records['CVE-3']), 'text_matches': [],
                      'guesses': [{'robot': 'robot-vacuum', 'why': 'guesses this vacuum', 'quote': 'Vacuum firmware key'}]},
            'CVE-4': {'mark': 'oldmark', 'guesses': [{'robot': 'unitree-go2', 'why': 'stale', 'quote': 'x'}]},
        }}
        out = rr.map_records(CATALOG, records, guesses)
        self.assertEqual(out['CVE-3'], [{'robot': 'robot-vacuum', 'match': 'ai', 'why': 'guesses this vacuum',
                                         'quote': 'Vacuum firmware key'}])
        self.assertNotIn('CVE-4', out)  # stale guesses for changed text are ignored

    def test_ai_guess_added_only_for_unmatched_robots(self):
        records = {'CVE-5': {'id': 'CVE-5', 'title': 'Unitree firmware issue', 'summary': '',
                             'products': ['Unitree']}}
        guesses = {'items': {'CVE-5': {'mark': rr.mark_of(records['CVE-5']), 'text_matches': [],
                                       'guesses': [{'robot': 'robot-vacuum', 'why': 'guess', 'quote': 'x'}]}}}
        out = rr.map_records(CATALOG, records, guesses)
        by_robot = {h['robot']: h['match'] for h in out['CVE-5']}
        self.assertEqual(by_robot, {'unitree-g1': 'uses', 'unitree-go2': 'uses', 'robot-vacuum': 'ai'})

    def test_guess_only_new_vulnerabilities_and_known_ids(self):
        import json, tempfile
        with tempfile.TemporaryDirectory() as d:
            paths = {k: os.path.join(d, k) for k in ('catalog.json', 'alerts.json', 'ai_alerts.json', 'new.jsonl', 'guesses.json')}
            with open(paths['catalog.json'], 'w', encoding='utf-8') as f:
                json.dump(CATALOG, f)
            with open(paths['alerts.json'], 'w', encoding='utf-8') as f:
                json.dump({'records': [
                    {'id': 'CVE-1', 'title': 'Unitree G1 issue', 'summary': '', 'products': []},
                    {'id': 'CVE-2', 'title': 'Unknown vacuum issue', 'summary': '', 'products': []},
                    {'id': 'CVE-3', 'title': 'Old issue not in new', 'summary': '', 'products': []},
                    {'id': 'CVE-4', 'title': 'New paper not a vulnerability', 'summary': '', 'products': []},
                ]}, f)
            with open(paths['ai_alerts.json'], 'w', encoding='utf-8') as f:
                json.dump({'alerts': {}, 'resolved': {}}, f)
            with open(paths['new.jsonl'], 'w', encoding='utf-8') as f:
                f.write(json.dumps({'id': 'euvd:2', 'cve_id': 'CVE-2', 'item_type': 'cve'}) + '\n')
                f.write(json.dumps({'id': 'arxiv:4', 'cve_id': None, 'item_type': 'paper'}) + '\n')
            old = {k: getattr(rr, k) for k in ('CATALOG', 'ALERTS', 'AI_ALERTS', 'NEW', 'GUESSES')}
            rr.CATALOG, rr.ALERTS = paths['catalog.json'], paths['alerts.json']
            rr.AI_ALERTS, rr.NEW, rr.GUESSES = paths['ai_alerts.json'], paths['new.jsonl'], paths['guesses.json']
            try:
                done = rr.guess(5, gather=lambda item: '', ask=lambda catalog, text: [
                    {'robot': 'unitree-go2', 'why': 'model guess', 'quote': 'Unknown vacuum issue'},
                    {'robot': 'not-a-robot', 'why': 'drop', 'quote': 'Unknown vacuum issue'},
                    {'robot': 'robot-vacuum', 'why': 'made-up quote', 'quote': 'text that is not there'},
                ])
                with open(paths['guesses.json'], encoding='utf-8') as f:
                    saved = json.load(f)['items']
            finally:
                for k, v in old.items():
                    setattr(rr, k, v)
        self.assertEqual(done, 1)
        self.assertEqual(list(saved), ['CVE-2'])
        self.assertEqual(saved['CVE-2']['guesses'],
                         [{'robot': 'unitree-go2', 'why': 'model guess', 'quote': 'Unknown vacuum issue'}])

    def test_full_text_match_wins_without_calling_the_model(self):
        import json, tempfile
        with tempfile.TemporaryDirectory() as d:
            paths = {k: os.path.join(d, k) for k in ('catalog.json', 'alerts.json', 'ai_alerts.json', 'new.jsonl', 'guesses.json')}
            with open(paths['catalog.json'], 'w', encoding='utf-8') as f:
                json.dump(CATALOG, f)
            with open(paths['alerts.json'], 'w', encoding='utf-8') as f:
                json.dump({'records': [
                    {'id': 'CVE-7', 'title': 'Firmware key issue', 'summary': '', 'products': [], 'url': 'https://example.com/a'},
                ]}, f)
            with open(paths['ai_alerts.json'], 'w', encoding='utf-8') as f:
                json.dump({'alerts': {}, 'resolved': {}}, f)
            with open(paths['new.jsonl'], 'w', encoding='utf-8') as f:
                f.write(json.dumps({'id': 'euvd:7', 'cve_id': 'CVE-7', 'item_type': 'vuln'}) + '\n')
            old = {k: getattr(rr, k) for k in ('CATALOG', 'ALERTS', 'AI_ALERTS', 'NEW', 'GUESSES')}
            rr.CATALOG, rr.ALERTS = paths['catalog.json'], paths['alerts.json']
            rr.AI_ALERTS, rr.NEW, rr.GUESSES = paths['ai_alerts.json'], paths['new.jsonl'], paths['guesses.json']

            def fail(catalog, text):
                raise AssertionError('the model must not be called when the full text names the robot')

            try:
                done = rr.guess(5, gather=lambda item: 'This affects the ECOVACS Deebot vacuum.', ask=fail)
                with open(paths['guesses.json'], encoding='utf-8') as f:
                    saved = json.load(f)
                catalog = json.load(open(paths['catalog.json'], encoding='utf-8'))
                alerts = json.load(open(paths['alerts.json'], encoding='utf-8'))
                mapped = rr.map_records(catalog, rr.merged_records(alerts, {}), saved)
            finally:
                for k, v in old.items():
                    setattr(rr, k, v)
        self.assertEqual(done, 1)
        self.assertEqual(saved['items']['CVE-7']['text_matches'],
                         [{'robot': 'robot-vacuum', 'match': 'named', 'why': 'Deebot'}])
        self.assertEqual(mapped['CVE-7'], [{'robot': 'robot-vacuum', 'match': 'named', 'why': 'Deebot'}])

    def test_alerts_keep_only_watched_exploit_or_robot_records(self):
        import json, tempfile
        sys.path.insert(0, os.path.dirname(os.path.abspath(rr.__file__)))
        import build
        rows = [
            {'id': 'rvd:1', 'item_type': 'vuln', 'title': 'RVD#1: some code warning', 'url': 'u1', 'summary': ''},
            {'id': 'rvd:2', 'item_type': 'vuln', 'title': 'Unitree G1 issues', 'url': 'u2', 'summary': ''},
            {'id': 'nvd:CVE-9', 'item_type': 'cve', 'title': 'CVE-9: exploit out', 'url': 'u3', 'summary': '', 'has_poc': True},
        ]
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, 'items.jsonl')
            with open(path, 'w', encoding='utf-8') as f:
                for r in rows:
                    f.write(json.dumps(r) + '\n')
            old = build.DB
            build.DB = path
            try:
                got = [r['id'] for r, names in build.from_db([], CATALOG, rr.compile_catalog(CATALOG))]
            finally:
                build.DB = old
        self.assertEqual(got, ['2', 'CVE-9'])

    def test_merge_prefers_ai_versions_and_keeps_products(self):
        alerts = {'records': [{'id': 'X', 'title': 't', 'products': ['Unitree'], 'versions': []}]}
        ai = {'resolved': {'X': {'id': 'X', 'title': 't', 'versions': [{'affected': 'fw', 'fixed': '1.2'}],
                                 'products': []}}}
        merged = rr.merged_records(alerts, ai)['X']
        self.assertEqual(merged['products'], ['Unitree'])
        self.assertEqual(merged['versions'][0]['fixed'], '1.2')
        self.assertTrue(merged['backlog'])


if __name__ == '__main__':
    unittest.main()
