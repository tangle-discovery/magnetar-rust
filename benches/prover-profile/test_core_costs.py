#!/usr/bin/env python3
"""Calibrate the cost report on retained native measurements and bad captures."""
import copy
from fractions import Fraction
import importlib.util
import json
from pathlib import Path
import unittest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
spec = importlib.util.spec_from_file_location('core_costs', HERE / 'core_costs.py')
costs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(costs)


class NativeCostReport(unittest.TestCase):
    def setUp(self):
        self.capture = json.loads((ROOT / 'bench-results/d/packed-e16/stages.json').read_text())

    def test_retained_complete_native_captures(self):
        fixtures = sorted((ROOT / 'bench-results/d').glob('*/stages.json'))
        self.assertGreaterEqual(len(fixtures), 3)
        for path in fixtures:
            with self.subTest(path=path):
                capture = json.loads(path.read_text())
                report = costs.summarize(capture, paper_rate=7_200_000)
                budget = Fraction(12 * 1_000_000, 7_200_000)
                self.assertEqual(report['rss_kib_lifetime_peak_wait4'], capture['rss_kib_lifetime_peak_wait4'])
                for observed, raw in zip(report['stages'], capture['stages']):
                    exact = Fraction(str(raw['cpu_s_sampled'])) * 1_000_000 / capture['trace']['records']
                    self.assertAlmostEqual(observed['core_us_per_trace_cycle'], float(exact))
                    self.assertEqual(observed['rebuild_required_by_whole_prover_budget'], exact > budget)
                    self.assertEqual(observed['rss_kib_sampled_peak'], raw.get('rss_kib_sampled_peak'))
                    self.assertEqual(observed['threads_max_observed'], raw.get('threads_max_observed'))
                # A standards-compliant JSON consumer must be able to read it.
                json.dumps(report, allow_nan=False)

    def test_bad_capture_refusal(self):
        def missing_stage(d):
            d['stages'].pop(3)

        def duplicate_stage(d):
            d['stages'][1]['stage'] = d['stages'][0]['stage']

        changes = [
            ('partial', lambda d: d.update(status='RUNNING')),
            ('missing-stage', missing_stage),
            ('duplicate-stage', duplicate_stage),
            ('nan-cpu', lambda d: d['stages'][0].update(cpu_s_sampled=float('nan'))),
            ('infinite-wall', lambda d: d.update(wall_s_lifetime=float('inf'))),
            ('negative-cpu', lambda d: d['stages'][0].update(cpu_s_sampled=-1)),
            ('wrong-wall-total', lambda d: d.update(wall_s_lifetime=d['wall_s_lifetime'] + 1)),
            ('zero-rows', lambda d: d['trace'].update(records=0)),
            ('boolean-rows', lambda d: d['trace'].update(records=True)),
            ('missing-source', lambda d: d.update(source='')),
            ('missing-binary', lambda d: d.update(binary_sha256='')),
            ('negative-rss', lambda d: d['stages'][0].update(rss_kib_sampled_peak=-1)),
        ]
        for name, change in changes:
            with self.subTest(name=name):
                capture = copy.deepcopy(self.capture)
                change(capture)
                with self.assertRaises(ValueError):
                    costs.summarize(capture)

    def test_reference_parameters_refuse_nonfinite_and_boolean(self):
        for rate in [0, -1, float('nan'), float('inf'), True]:
            with self.subTest(rate=rate), self.assertRaises(ValueError):
                costs.summarize(self.capture, paper_rate=rate)
        for cores in [0, -1, 1.5, True]:
            with self.subTest(cores=cores), self.assertRaises(ValueError):
                costs.summarize(self.capture, paper_cores=cores)


if __name__ == '__main__':
    unittest.main()
