"""Exercise normal portal fallback using synthetic files and a local curl stub."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / 'tests' / 'fixtures'
CURL = r'''#!/bin/bash
case "$*" in
  *' -G '*'/cas/create '*)
    for arg in "$@"; do
      case "$arg" in
        */cas/create) echo "${arg%/eportal/portal/cas/create}" >> "$CAMPUS_WORK/seen" ;;
      esac
    done
    echo "HTTP/1.1 200" > "$CAMPUS_WORK/create.hdr"
    echo '{}' > "$CAMPUS_WORK/create.body"
    echo 200 ;;
  *loadConfig*) echo '{}' ;;
  *a41.js*)
    echo "${!#}" >> "$CAMPUS_WORK/seen"
    printf '%s\n%s' "$CONFIG" "$CONFIG_STATUS" ;;
  *) echo page >> "$CAMPUS_WORK/seen"; printf '%s\n200' "$HTML" ;;
esac
'''


class PortalFallback(unittest.TestCase):
    def simulate(self, html=None, config=None, status=200):
        with tempfile.TemporaryDirectory() as path:
            d = Path(path)
            (d / 'curl').write_text(CURL)
            (d / 'curl').chmod(0o700)
            env = dict(PATH=path + ':' + os.environ['PATH'], CAMPUS_CONF='/dev/null',
                       CAMPUS_WORK=path, CAMPUS_LOG=str(d / 'log'),
                       CAMPUS_REDIRECT='https://rz.hstc.edu.cn/a79.htm?wlanuserip=192.0.2.1&usermac=PRIVATE',
                       HTML=html or (FIXTURES / 'portal.html').read_text(),
                       CONFIG=config or (FIXTURES / 'a41.js').read_text(), CONFIG_STATUS=str(status))
            result = subprocess.run(['bash', str(ROOT / 'campus-sso-login.sh'), '--force'],
                                    env=env, capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn('Could not start sign-in', result.stdout)
            self.assertNotIn('PRIVATE', (d / 'log').read_text())
            return [line.replace('https://rz.hstc.edu.cn', '').replace('http://rz.hstc.edu.cn', '')
                    for line in (d / 'seen').read_text().splitlines()]

    def test_external(self):
        self.assertEqual(self.simulate(), [':801', ':802', 'page', '/a41.js?version=123',
                                           ':1801', ':1802', ':80'])

    def test_inline_wins(self):
        self.assertEqual(self.simulate('var epHTTPPort=8888;\n<script src="a41.js"></script>'),
                         [':801', ':802', 'page', '/a41.js', ':8888', ':1802', ':80'])

    def test_no_extra_fetch(self):
        self.assertEqual(self.simulate('var epHTTPPort=801; var enHTTPSPort=802;\n<script src="a41.js"></script>'),
                         [':801', ':802', 'page', ':80'])
        self.assertEqual(self.simulate('<script src="https://example.invalid/a41.js"></script>'),
                         [':801', ':802', 'page', ':80'])

    def test_invalid_ports_and_http_errors(self):
        for kwargs in [dict(config='var epHTTPPort=0; var enHTTPSPort=65536;'), dict(status=404)]:
            self.assertEqual(self.simulate(**kwargs), [':801', ':802', 'page', '/a41.js?version=123', ':80'])
