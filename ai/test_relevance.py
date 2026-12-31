import json, os, tempfile, unittest
import relevance

def rec(i, title, kind='paper', summary=None):
    return {'id': i, 'item_type': kind, 'title': title, 'summary': title if summary is None else summary,
            'triage_status': 'pending'}

class Relevance(unittest.TestCase):
    def test_apply_moves_noise_and_brings_it_back(self):
        data = [{**rec(str(i), t), 'relevant': y} for i, (t, y) in enumerate(
            [('spoofing attack on drone navigation', 1), ('hijacking a robot over the network', 1),
             ('cooking with seasonal vegetables', 0), ('history of seasonal cooking', 0)] * 3)]
        model = {**relevance.train(data), 'threshold': 0.5}
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, 'items.jsonl')
            with open(path, 'w') as f:
                for r in (rec('a', 'drone spoofing attack'), rec('b', 'seasonal cooking'), rec('c', 'seasonal cooking', 'cve')):
                    f.write(json.dumps(r) + '\n')
            relevance.apply(d, model)
            self.assertEqual([x['id'] for _, x in relevance.lines(path)], ['a', 'c'])
            relevance.apply(d, {**model, 'threshold': -1})  # a model that accepts everything
            self.assertEqual([x['id'] for _, x in relevance.lines(path)], ['a', 'b', 'c'])

    def test_threshold_comes_from_validation(self):
        data = [{**rec(str(i), t), 'relevant': y} for i, (t, y) in enumerate(
            [('spoofing attack on drone navigation', 1), ('hijacking a robot over the network', 1),
             ('cooking with seasonal vegetables', 0), ('history of seasonal cooking', 0)] * 3)]
        scored = relevance.cv_scores(data)
        t, f1, precision, recall = relevance.best_threshold(scored)
        self.assertGreater(f1, 0.5)
        self.assertTrue(0 < t < 1)

    def test_human_decision_overrides_seed_label(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, 'items.jsonl'), 'w') as f:
                f.write(json.dumps({**rec('x', 'some item'), 'triage_status': 'rejected'}) + '\n')
            labels = os.path.join(d, 'labels.jsonl')
            with open(labels, 'w') as f:
                f.write(json.dumps({'id': 'x', 'relevant': 1, 'title': 'some item', 'summary': ''}) + '\n')
            self.assertEqual([(x['id'], x['relevant']) for x in relevance.examples(d, labels)], [('x', 0)])

    def test_saved_model_is_not_replaced_by_a_worse_one(self):
        with tempfile.TemporaryDirectory() as d:
            labels = os.path.join(d, 'labels.jsonl')
            with open(labels, 'w') as f:
                # one text carries both labels, so a trained model cannot score F1 1.0
                for i, (t, y) in enumerate(
                        [('spoofing attack on drone navigation', 1), ('hijacking a robot over the network', 1),
                         ('cooking with seasonal vegetables', 0), ('history of seasonal cooking', 0),
                         ('spoofing attack on drone navigation', 0)] * 3):
                    f.write(json.dumps({**rec(str(i), t), 'relevant': y}) + '\n')
            model = relevance.fit(d, labels=labels)
            self.assertLess(model['f1'], 1.0)
            self.assertTrue(os.path.exists(os.path.join(d, relevance.MODEL)))
            better = {**model, 'f1': 1.0, 'threshold': 0.123, 'marker': 'saved'}
            with open(os.path.join(d, relevance.MODEL), 'w') as f:
                json.dump(better, f)
            kept = relevance.fit(d, labels=labels)
            self.assertEqual((kept['threshold'], kept.get('marker')), (0.123, 'saved'))

    def test_rvd_code_scanning_noise_is_filtered_but_cves_stay(self):
        model = relevance.fit('data', save_model=False)
        noise = {**rec('n', 'RVD#1044: (warning) fscanf() without field width limits can crash with huge input', 'vuln'), 'source': 'rvd',
                 'summary': '{ "type": "bug" }'}
        self.assertFalse(relevance.keep(model, noise))
        weakness = {**rec('w', 'RVD#525: Missing parameter in ROS service call', 'vuln'), 'source': 'rvd',
                    'summary': '{ "type": "weakness" }'}
        self.assertFalse(relevance.keep(model, weakness))
        robot = {**rec('r', "RVD#14: Insecure transport in SoftBank's Pepper and NAO robot's Qi Protocol", 'vuln'),
                 'source': 'rvd', 'summary': '{ "type": "vulnerability" }'}
        self.assertTrue(relevance.keep(model, robot))
        cve = {**rec('c', 'RVD#1465: getchar.c in Vim allows remote attackers to execute commands', 'vuln'),
               'source': 'rvd', 'cve_id': 'CVE-2019-12735'}
        self.assertTrue(relevance.keep(model, cve))

    def test_model_rejects_name_collisions(self):
        model = relevance.fit('data', save_model=False)
        for title, summary in [
            ('Robot Framework command injection', 'Robot Framework is a generic test automation framework.'),
            ('MOVEit Transfer authentication bypass vulnerability', 'Progress MOVEit Transfer is a managed file transfer product.'),
            ('RuggedCom ROS denial of service vulnerability', 'RuggedCom Rugged Operating System (ROS) for network switches.'),
            ('Bypass of the I am not a robot CAPTCHA check', 'An attacker can bypass the reCAPTCHA human verification check.'),
        ]:
            self.assertFalse(relevance.keep(model, rec('t', title, summary=summary)), title)
        for title in ('Backdoor in a humanoid robot controller', 'Drone GPS spoofing attack'):
            self.assertTrue(relevance.keep(model, rec('t', title)), title)

    def test_robotics_dimensions_are_kept_and_lookalikes_are_rejected(self):
        model = relevance.fit('data', save_model=False)
        for title, summary in [
            ('Security flaws in surgical robots allow remote manipulation of robot arms',
             'A command injection in the da Vinci surgical robot controller.'),
            ('Hacking agricultural autonomous tractors via GNSS spoofing',
             'Researchers spoof GPS signals to hijack an autonomous farm tractor.'),
            ('Underwater ROV BlueROV2 command injection in MAVLink bridge',
             'The BlueROV2 bridge passes MAVLink messages to a shell.'),
            ('Exoskeleton firmware backdoor lets attacker disable joint limits',
             'A hardcoded credential in the Ekso exoskeleton firmware.'),
            ('Humanoid robot policy jailbreak via prompt injection in scene text',
             'A written instruction injects a prompt into a vision-language-action policy.'),
        ]:
            self.assertTrue(relevance.keep(model, rec('t', title, summary=summary)), title)
        for title, summary in [
            ('Deep learning for medical image diagnosis of tumors', 'A network classifies MRI scans.'),
            ('Drone photography composition tips', 'A guide to aerial photography.'),
            ('Website authentication bypass in a content management system', 'A CMS plugin flaw.'),
        ]:
            self.assertFalse(relevance.keep(model, rec('t', title, summary=summary)), title)

if __name__ == '__main__':
    unittest.main()
