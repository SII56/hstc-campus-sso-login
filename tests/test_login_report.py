import runpy
import unittest
from pathlib import Path

report = runpy.run_path(str(Path(__file__).resolve().parents[1] / 'login-report.py'))['report']


class ReportTests(unittest.TestCase):
    def test_reconnect_across_midnight(self):
        result = report("""23:59:57.900 Signing out...
23:59:57.910 [debug] Waiting 2s after unbind.
23:59:59.980 Signed out.
00:00:00.020 Contacting the campus portal...
00:00:00.040 [timing] start discovery
00:00:00.100 [timing] end discovery 0
00:00:00.120 Signing in...
00:00:00.240 [debug] CAS issued a ticket without asking for credentials
00:00:00.241 [debug] Waiting 2s before verification.
00:00:02.300 Connected. Internet access verified.""".splitlines())
        for part in ('Reconnect total: 4400ms', 'discovery 60ms', 'SSO verification: 2060ms',
                     'Login total: 2280ms', 'Result: online'):
            self.assertIn(part, result)

    def test_ticket_is_not_connectivity(self):
        result = report("""2026-12-19 12:00:00.000 Contacting the campus portal...
2026-12-19 12:00:00.100 Signing in...
2026-12-19 12:00:00.130 [info] CAS issued a ticket
2026-12-19 12:00:00.140 Checking internet access...
2026-12-19 12:00:10.150 [debug] [timing] probe 8010ms 28
2026-12-19 12:00:10.151 Could not confirm internet access. PRIVATE""".splitlines())
        self.assertIn('Result: unconfirmed', result)
        self.assertIn('CAS ticket observed.', result)
        self.assertIn('probe 8010ms (curl exit 28)', result)
        self.assertNotIn('PRIVATE', result)

    def test_legacy_and_incomplete(self):
        lines = ['12:00:00 Contacting the campus portal...', '12:00:01 Already online.']
        self.assertIn('Login total: 1s', report(lines))
        self.assertIn('incomplete', report(lines + ['12:05:00 Contacting the campus portal...']))


stats = runpy.run_path(str(Path(__file__).resolve().parents[1] / 'login-report.py'))['stats']


class HistoryTests(unittest.TestCase):
    def test_distribution_and_limit(self):
        rows = []
        for ms in (100, 200, 600):
            rows.extend(['10:00:00.000 Contacting the campus portal...',
                         f'10:00:00.{ms} Connected. Internet access verified.'])
        self.assertIn('Login total 3 300.0 200.0 100 600', ' '.join(stats(rows).split()))
        self.assertIn('Login total 2 400.0 400.0 200 600', ' '.join(stats(rows, 2).split()))

    def test_rates_and_outcomes(self):
        lines = """10:00:00 Signing out...
10:00:00 [debug] Waiting 500ms (unbind).
10:00:01 [debug] Waiting 750ms (unbind).
10:00:02 [debug] Waiting 1000ms (unbind).
10:00:03 [debug] Waiting 500ms (logout).
10:00:04 Signed out.
10:00:04 Contacting the campus portal...
10:00:05 [debug] Waiting 500ms (verification).
10:00:06 Connected. Internet access verified.
10:01:00 Contacting the campus portal...
10:01:01 [debug] Waiting 500ms (verification).
10:01:02 [debug] Waiting 750ms (verification).
10:01:03 Could not confirm internet access.
10:02:00 Contacting the campus portal...
10:02:01 ERROR: PRIVATE
10:03:00 Contacting the campus portal...
10:03:01 Already online. No sign-in needed.
10:04:00 Contacting the campus portal...""".splitlines()
        text = stats(lines)
        for part in ('MAC unbind: 0/1', 'CAS sign-out: 1/1', 'Verification: 1/2 (50.0%)',
                     'incomplete: 1', 'already online: 1', 'error: 1', 'unconfirmed: 1'):
            self.assertIn(part, text)
        self.assertNotIn('PRIVATE', text)
        self.assertIn('Login total 1 2.0 2.0 2 2', ' '.join(text.split()))

    def test_legacy_is_separate(self):
        text = stats(['12:00:00 Contacting the campus portal...', '12:00:01 Connected.',
                      '12:01:00.000 Contacting the campus portal...',
                      '12:01:00.010 [debug] Waiting 500ms (verification).',
                      '12:01:00.600 Connected.'])
        self.assertIn('seconds (coarse)', text)
        self.assertIn('Adaptive | ms', text)
        self.assertIn('Verification: 1/1', text)
        self.assertIn('No recent login', stats([]))
