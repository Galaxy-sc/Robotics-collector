import datetime as dt, unittest
import pages, triage

def item(**k):
    return {'id': 'nvd:CVE-1', 'cve_id': 'CVE-1', 'item_type': 'cve', 'title': 'robot RCE', 'url': 'u', 'published': '2026-12-20',
            'summary': 'Unauthenticated remote code execution.', 'cvss_vector': 'CVSS:3.1/AV:A/AC:L/PR:N/C:H', 'has_poc': True, **k}

def answer(**k):
    return {'robot': True, 'reach': 'nearby_radio', 'impact': 'code_execution', 'default_or_hardcoded_credentials': False,
            'needs_non_default_setting': False, 'setting_quote': '', 'impact_quote': 'remote code execution', 'fixed_version': '', 'fix_quote': '', 'reason': 'r', **k}

def state():
    return {'queue': {}, 'done': {}, 'alerts': {}, 'resolved': {}}

TODAY = dt.date(2026, 12, 27)

class Triage(unittest.TestCase):
    def test_alert_leaves_after_ten_days_or_a_fix(self):
        s = state()
        triage.ingest(s, [item()])  # published 2026-12-20
        triage.run(s, TODAY, model=lambda t: answer(), fix_of=lambda r, m: '')
        self.assertIn('CVE-1', s['alerts'])
        triage.ingest(s, [])  # new.jsonl is empty the next day
        triage.run(s, dt.date(2026, 12, 30), model=None, fix_of=lambda r, m: '')  # day 10
        self.assertIn('CVE-1', s['alerts'])
        triage.run(s, dt.date(2026, 12, 31), model=None, fix_of=lambda r, m: '')  # day 11: older tab
        self.assertEqual((list(s['alerts']), list(s['resolved'])), ([], ['CVE-1']))
        self.assertNotIn('summary', s['resolved']['CVE-1'])  # the archive keeps no long summary
        fixed = state()
        triage.ingest(fixed, [item()])
        triage.run(fixed, TODAY, model=lambda t: answer(), fix_of=lambda r, m: '2.0')
        self.assertEqual((list(fixed['alerts']), list(fixed['resolved'])), ([], ['CVE-1']))

    def test_failures_lose_nothing(self):
        s = state()
        triage.ingest(s, [item()])
        def down(*a):
            raise OSError('down')
        triage.run(s, TODAY, model=down, fix_of=down)
        self.assertIn('CVE-1', s['queue'])
        triage.run(s, TODAY, model=lambda t: answer(), fix_of=down)
        self.assertIn('CVE-1', s['alerts'])
        triage.run(s, TODAY, model=None, fix_of=down)
        self.assertIn('CVE-1', s['alerts'])

    def test_rules(self):
        self.assertFalse(triage.decide(item(), answer(robot=False)))
        self.assertFalse(triage.decide(item(cvss_vector='CVSS:3.1/AV:L/PR:N/C:H'), answer()))
        self.assertFalse(triage.decide(item(cvss_vector='CVSS:3.1/AV:N/PR:N/C:N/I:N/A:H'), answer()))
        # an invented quote does not hide a flaw
        self.assertTrue(triage.decide(item(), answer(needs_non_default_setting=True, setting_quote='only when debug is on')))

    def test_alert_needs_proof_in_the_text(self):
        x = item(title='robot bug', summary='A crash in the planner.')
        self.assertFalse(triage.decide(x, answer()))  # the quote is not in the text
        self.assertFalse(triage.decide(x, answer(impact_quote='A crash in the planner.')))
        self.assertTrue(triage.decide(x, answer(), web='This gives remote code execution.'))
        # a linked page cannot clear a flaw by claiming it needs a setting
        a = answer(needs_non_default_setting=True, setting_quote='only when debug is on')
        self.assertTrue(triage.decide(item(), a, web='only when debug is on'))
        self.assertFalse(triage.decide(item(), a, official='only when debug is on'))

    def test_rules_change_judges_old_alerts_again(self):
        s = state()
        triage.ingest(s, [item()])
        triage.run(s, TODAY, model=lambda t: answer(), fix_of=lambda r, m: '')
        triage.migrate(s)
        self.assertEqual((list(s['alerts']), list(s['queue']), s['done']), (['CVE-1'], ['CVE-1'], {}))
        triage.run(s, TODAY, model=lambda t: answer(impact='denial_of_service'), fix_of=lambda r, m: '')
        self.assertEqual((s['alerts'], s['queue']), ({}, {}))

    def test_model_reads_the_fetched_pages(self):
        def get(url, headers={}):
            return {'vulnerabilities': [{'cve': {'descriptions': [{'lang': 'en', 'value': 'Official words.'}],
                    'references': [{'url': 'https://example.org/poc'}],
                    'metrics': {'cvssMetricV31': [{'cvssData': {'vectorString': 'CVSS:3.1/AV:N/PR:N'}}]}}}]}
        s, seen = state(), []
        triage.ingest(s, [item(cvss_vector=None)])
        def model(text):
            seen.append(text)
            return answer()
        triage.run(s, TODAY, model=model, fix_of=lambda r, m: '',
                   context=lambda x: pages.gather(x, get, fetch=lambda url: 'Page words.'))
        self.assertIn('Official words.', seen[0])
        self.assertIn('Page words.', seen[0])
        self.assertEqual(s['alerts']['CVE-1']['cvss_vector'], 'CVSS:3.1/AV:N/PR:N')

    def test_private_and_plain_links_are_not_fetched(self):
        for url in ('http://example.org/', 'https://127.0.0.1/', 'https://169.254.169.254/x', 'file:///etc/passwd'):
            self.assertFalse(pages.public(url), url)

    def test_no_record_is_forced_by_name_or_list(self):
        x = item(cve_id='CVE-2025-35027', known_exploited=True)
        self.assertFalse(triage.decide(x, answer(impact='denial_of_service')))

    def test_parallel_parts_are_merged_and_nothing_is_lost(self):
        base = triage.empty()
        triage.ingest(base, [item(cve_id=f'CVE-{i}', id=f'nvd:CVE-{i}') for i in range(25)])
        shards = triage.split(base)
        self.assertEqual((len(shards), sum(map(len, shards))), (3, 25))
        part = triage.empty()
        part['queue'] = {k: base['queue'][k] for k in shards[0]}
        triage.run(part, TODAY, model=lambda t: answer(), fix_of=lambda r, m: '')
        triage.merge(base, shards[0], part)  # the other two jobs never reported
        self.assertEqual((len(base['alerts']), len(base['queue'])), (len(shards[0]), 25 - len(shards[0])))

    def test_review_removes_but_keeps_the_record(self):
        s = triage.empty()
        triage.ingest(s, [item()])
        triage.run(s, TODAY, model=lambda t: answer(), fix_of=lambda r, m: '')
        def down(t):
            raise OSError('down')
        triage.review(s, model=down)
        self.assertIn('CVE-1', s['alerts'])
        triage.review(s, model=lambda t: {'urgent': False, 'why': 'only a crash'})
        self.assertEqual((s['alerts'], s['rejected']['CVE-1']['review']), ({}, 'only a crash'))
        self.assertNotIn('summary', s['rejected']['CVE-1'])

    def test_only_records_with_exploit_evidence_are_queued(self):
        s = state()
        triage.ingest(s, [item(has_poc=False, summary='A bug.'), item(item_type='paper')])
        self.assertEqual(s['queue'], {})

if __name__ == '__main__':
    unittest.main()
