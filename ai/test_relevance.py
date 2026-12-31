import json, os, tempfile, unittest
import relevance

def rec(i, title, kind='paper'):
    return {'id': i, 'item_type': kind, 'title': title, 'summary': title, 'triage_status': 'pending'}

class Relevance(unittest.TestCase):
    def test_apply_moves_noise_and_brings_it_back(self):
        model = relevance.train([{**rec(str(i), t), 'relevant': y} for i, (t, y) in enumerate(
            [('spoofing attack on drone navigation', 1), ('hijacking a robot over the network', 1),
             ('cooking with seasonal vegetables', 0), ('history of seasonal cooking', 0)] * 3)])
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, 'items.jsonl')
            with open(path, 'w') as f:
                for r in (rec('a', 'drone spoofing attack'), rec('b', 'seasonal cooking'), rec('c', 'seasonal cooking', 'cve')):
                    f.write(json.dumps(r) + '\n')
            relevance.apply(d, model)
            self.assertEqual([x['id'] for _, x in relevance.lines(path)], ['a', 'c'])
            relevance.apply(d, (model[0], model[1], 50))  # a model that accepts everything
            self.assertEqual([x['id'] for _, x in relevance.lines(path)], ['a', 'b', 'c'])

if __name__ == '__main__':
    unittest.main()
