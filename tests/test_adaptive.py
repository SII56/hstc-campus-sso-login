"""Run the Bash client against scripted local responses, without network access."""
import os
from pathlib import Path
import runpy
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
report = runpy.run_path(str(ROOT / 'login-report.py'))['report']

CURL = r'''#!/bin/bash
case "$*" in
  *generate_204*)
    read -r state < "$CAMPUS_WORK/states"
    sed '1d' "$CAMPUS_WORK/states" > "$CAMPUS_WORK/next"
    mv "$CAMPUS_WORK/next" "$CAMPUS_WORK/states"
    case "$state" in
      online) echo 204 ;;
      portal) printf 'redirect ?wlanuserip=PRIVATE&wlanusermac=PRIVATE\n200' ;;
      redirect) printf 'Location: /?usermac=PRIVATE&wlanuserip=PRIVATE\r\n\r\n302' ;;
      error) printf 'wlanuserip=PRIVATE&usermac=PRIVATE\n200'; exit 28 ;;
      *) printf 'unrelated page\n200' ;;
    esac ;;
  *cas/logout*) echo logout >> "$CAMPUS_WORK/actions" ;;
  *cas/create*) echo login >> "$CAMPUS_WORK/actions" ;;
esac
'''


class AdaptiveTests(unittest.TestCase):
    def simulate(self, states, menu=False, debug=False):
        with tempfile.TemporaryDirectory() as path:
            d = Path(path)
            for name, src in [('curl', CURL), ('sleep', '#!/bin/bash\necho "$1" >> "$CAMPUS_WORK/actions"\n')]:
                (d / name).write_text(src)
                (d / name).chmod(0o700)
            (d / 'states').write_text('\n'.join(states) + '\n')
            env = dict(PATH=path + ':' + os.environ['PATH'], CAMPUS_CONF='/dev/null',
                       CAMPUS_WORK=path, CAMPUS_LOG=str(d / 'log'))
            run = subprocess.run(['bash', str(ROOT / 'campus-sso-login.sh'),
                                  '--menu' if menu else '--logout'] + (['--debug'] if debug else []), env=env,
                                 capture_output=True, text=True, input='5\n\n0\n' if menu else '',
                                 timeout=15)
            log = (d / 'log').read_text()
            self.assertNotIn('PRIVATE', log + run.stdout + run.stderr)
            self.assertEqual('[debug]' in run.stdout, debug)
            self.assertEqual('[timing]' in run.stdout, debug)
            self.assertIn('[timing] probe', log)
            self.output = run.stdout
            return run.returncode, (d / 'actions').read_text().splitlines(), log

    def test_first_check(self):
        code, actions, log = self.simulate(['portal'])
        self.assertEqual((code, actions), (0, ['0.500']))
        self.assertIn('Signed out.', log)
        self.assertIn('CAS sign-out was not requested.', log)

    def test_modes_propagate_to_menu_actions(self):
        for debug in (False, True):
            _, _, log = self.simulate(['online', 'portal', 'online', 'online'], menu=True, debug=debug)
            self.assertIn('[info] Campus portal confirmed.', self.output)
            self.assertEqual('Waiting 500ms (unbind).' in self.output, debug)
            self.assertIn('Waiting 500ms (unbind).', log)
            self.assertEqual('[timing] unbind' in self.output, debug)

    def test_delayed_unbind(self):
        code, actions, _ = self.simulate(['online', 'redirect'])
        self.assertEqual((code, actions), (0, ['0.500', '0.750']))

    def test_cas_fallback(self):
        code, actions, log = self.simulate(['online'] * 4 + ['portal'])
        self.assertIn('CAS sign-out requested, session status unverified.', log)
        self.assertEqual(code, 0)
        self.assertEqual(actions, ['0.500', '0.750', '1.000', 'logout', '0.500', '1.000'])

    def test_inconclusive(self):
        for state in ('error', 'unrelated'):
            code, actions, log = self.simulate([state] * 3)
            self.assertEqual(code, 2)
            self.assertEqual(actions, ['0.500', '0.750', '1.000'])
            self.assertNotIn('Signed out.', log)

    def test_menu_stops_on_timeout(self):
        _, actions, log = self.simulate(['error'] * 5, menu=True)
        self.assertNotIn('Contacting the campus portal', log)
        self.assertNotIn('login', actions)
        self.assertIn('inconclusive', log)

    def test_report(self):
        text = report("""12:00:00.000 Signing out...
12:00:00.010 [debug] Waiting 500ms (unbind).
12:00:00.550 [debug] Campus portal confirmed. CAS sign-out was not requested.
12:00:00.600 Signed out.
12:00:00.700 Contacting the campus portal...
12:00:01.000 Checking internet access...
12:00:01.010 [debug] Waiting 500ms (verification).
12:00:01.610 [debug] Waiting 750ms (verification).
12:00:02.410 Connected. Internet access verified.""".splitlines())
        self.assertIn('500ms scheduled', text)
        self.assertIn('1250ms scheduled', text)
        self.assertNotIn('fixed', text)
        self.assertIn('CAS sign-out not requested. CAS session unverified.', text)
