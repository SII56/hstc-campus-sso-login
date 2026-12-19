"""Exercise PowerShell discovery with a local curl.exe function and no credentials."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

POWERSHELL = shutil.which('pwsh') or shutil.which('powershell')
SCRIPT = Path(__file__).resolve().parents[1] / 'campus-sso-login.ps1'
MOCK = r'''
function curl.exe {
    $global:LASTEXITCODE = 0
    if ($args -contains '--version') { return 'mock curl' }
    $hdrFile = $args[[array]::IndexOf($args, '-D') + 1]
    $bodyFile = $args[[array]::IndexOf($args, '-o') + 1]
    $code = 200
    $text = '{}'
    if ($args -like '*/generate_204') {
        $code = $env:TEST_STATUS
        $text = 'https://example.invalid/a?wlanuserip=192.0.2.1&usermac=001122334455'
    } elseif ($args -like '*/cas/create') {
        [IO.File]::WriteAllText((Join-Path $env:TEMP 'device'), ($args -like 'mac_type=*')[0])
        $text = '{"authorize_uri":"https://example.invalid/form"}'
    } elseif ($args -contains 'https://example.invalid/form') {
        $text = '<input name="execution" value="test">'
    }
    [IO.File]::WriteAllText($hdrFile, "HTTP/1.1 $code OK")
    [IO.File]::WriteAllText($bodyFile, $text)
}
$options = @{}
if ($args -contains '-Pc') { $options.Pc = $true }
if ($args -contains '-Mp') { $options.Mp = $true }
& ./campus-sso-login.ps1 -DryRun -Sms -Mobile 000 @options
exit $LASTEXITCODE
'''


@unittest.skipUnless(POWERSHELL, 'requires pwsh or Windows PowerShell')
class PowerShellDiscovery(unittest.TestCase):
    def simulate(self, status, device=None):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            shutil.copyfile(SCRIPT, root / SCRIPT.name)
            (root / 'mock.ps1').write_text(MOCK)
            env = {k: v for k, v in os.environ.items() if not k.upper().startswith('CAMPUS_')}
            env.update(TEMP=folder, TEST_STATUS=str(status), POWERSHELL_TELEMETRY_OPTOUT='1')
            cmd = [POWERSHELL, '-NoProfile', '-NonInteractive', '-File', 'mock.ps1']
            if device:
                cmd.append(device)
            run = subprocess.run(cmd, cwd=root, env=env, text=True, errors='replace',
                                 capture_output=True, timeout=20)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            self.assertNotIn('UNHANDLED ERROR', run.stdout)
            if status == 204:
                self.assertIn('Already online', run.stdout)
                self.assertFalse((root / 'device').exists())
            else:
                self.assertIn('No SMS sent', run.stdout)
                self.assertEqual((root / 'device').read_text(), 'mac_type=0' if device == '-Pc' else 'mac_type=1')

    def test_menu_prompt_order(self):
        for choice, device, saved in [('1', '-Mp', False), ('5', '-Pc', False), ('1', '-Pc', True)]:
            with self.subTest(choice=choice, device=device, saved=saved), tempfile.TemporaryDirectory() as folder:
                root = Path(folder)
                # The test runner redirects stdin. Simulate a console and stop at the password prompt.
                script = SCRIPT.read_text().replace('-not [Console]::IsInputRedirected', '$true')
                (root / SCRIPT.name).write_text(script)
                if saved:
                    (root / 'campus.conf.ps1').write_text("$CAMPUS_USER = 'test-user'")
                mock = MOCK.split('$options =')[0] + r"""
function Read-Host {
    param([string]$Prompt, [switch]$AsSecureString)
    if ($Prompt -like '*Choose an option*') {
        if ($global:chosen) { return '0' }
        $global:chosen = $true
        return $env:TEST_CHOICE
    }
    if ($Prompt -like '*return to the menu*') { return '' }
    Add-Content -Path (Join-Path $env:TEMP 'prompts') -Value $Prompt -Encoding ASCII
    if ($AsSecureString) { throw 'End of simulated input' }
    return 'test-user'
}
& ./campus-sso-login.ps1 -Menu -Pc:($env:TEST_DEVICE -eq '-Pc') -Mp:($env:TEST_DEVICE -eq '-Mp')
"""
                (root / 'mock.ps1').write_text(mock)
                env = {k: v for k, v in os.environ.items() if not k.upper().startswith('CAMPUS_')}
                env.update(TEMP=folder, TEST_STATUS='200', TEST_CHOICE=choice, TEST_DEVICE=device,
                           POWERSHELL_TELEMETRY_OPTOUT='1')
                run = subprocess.run([POWERSHELL, '-NoProfile', '-NonInteractive', '-File', 'mock.ps1'],
                                     cwd=root, env=env, capture_output=True, text=True, errors='replace', timeout=15)
                self.assertTrue((root / 'prompts').exists(), run.stdout + run.stderr)
                expected = [] if saved else ['Student/Staff ID']
                expected.append('Unified-auth password')
                self.assertEqual((root / 'prompts').read_text().splitlines(), expected)
                self.assertEqual((root / 'device').read_text(), 'mac_type=0' if device == '-Pc' else 'mac_type=1')

    def test_http_200_preserves_device(self):
        for device in (None, '-Pc', '-Mp'):
            with self.subTest(device=device):
                self.simulate(200, device)

    def test_http_204_skips_login(self):
        self.simulate(204, '-Pc')
