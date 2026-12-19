#!/usr/bin/env python3
"""Diagnose the campus login page without signing in or saving page contents."""
import re
import subprocess
from pathlib import Path
from urllib.parse import urljoin, urlsplit

PROBE = 'http://connect.rom.miui.com/generate_204'
UA = ('Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 '
      '(KHTML, like Gecko) Chrome/120.0 Safari/537.36')
REPORT = Path(__file__).with_name('portal-check.log')
ERRORS = {6: 'DNS lookup failed', 7: 'connection failed', 28: 'timeout',
          35: 'TLS handshake failed', 60: 'certificate check failed',
          63: 'response too large'}


def fetch(url, label, log):
    # Keep the URL and response out of command-line arguments and files.
    result = subprocess.run(
        ['curl', '-q', '-gs', '--connect-timeout', '5', '-m', '8',
         '--max-filesize', '4194304', '-A', UA, '-i', '--suppress-connect-headers',
         '-K', '-'], input=('url = "' + url + '"\n').encode(),
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    if result.returncode:
        log(f'{label}: curl {result.returncode} ({ERRORS.get(result.returncode, "request failed")})')
        return 0, '', ''
    headers, _, data = result.stdout.partition(b'\r\n\r\n')
    status = re.match(rb'HTTP/\S+ (\d{3})', headers)
    code = int(status[1]) if status else 0
    location = re.search(rb'(?im)^location:[ \t]*([^\r\n]+)', headers)
    log(f'{label}: HTTP {code}, {len(data)} bytes')
    return code, location[1].decode('latin1').strip() if location else '', data.decode('latin1')


def check(log):
    code, url, body = fetch(PROBE, 'Network check', log)
    if not code:
        return
    if code == 204:
        log('Already online. Stay connected to campus Wi-Fi and run again after signing out.')
        return
    if not url:
        match = re.search(r"""https?://[^'"<> ]*wlanuserip=[^'"<> ]*""", body)
        if not match:
            log('No campus redirect found. Check Wi-Fi and DNS.')
            return
        url = match[0]
        log('Redirect source: page body')
    else:
        log('Redirect source: Location header')

    for hop in range(3):
        if not re.fullmatch(r'https?://rz\.hstc\.edu\.cn(?::(?:80|443))?(?:/[^\s"\\\x00-\x1f]*)?', url, re.I):
            log('Stopped: unexpected portal URL. No request sent to that address.')
            return
        code, location, body = fetch(url, f'Portal page {hop + 1}', log)
        if not code:
            return
        if 300 <= code < 400 and location:
            log('Extra redirect. The login script only reads the first response.')
            if urlsplit(url).scheme == 'https' and location.lower().startswith('http:'):
                log('Stopped before HTTPS downgrade.')
                return
            url = urljoin(url, location)
            continue
        if code != 200 or not body:
            log('No usable HTTP 200 page.')
            return
        log('External script tags: ' + str(len(re.findall(r'<script\b[^>]*\bsrc\s*=', body, re.I))))
        for key in ('epHTTPPort', 'enHTTPSPort'):
            strict = re.search(key + r' *= *([0-9]+)', body)
            loose = re.search(key + r"""['"]?\s*[:=]\s*['"]?([0-9]{1,5})\b""", body, re.I)
            if strict:
                log(f'{key}: current parser matches {strict[1][:5]}')
            elif loose:
                log(f'{key}: alternate syntax, port {loose[1]}')
            elif key.lower() in body.lower():
                log(f'{key}: name present, no numeric assignment recognized')
            else:
                log(f'{key}: absent from HTML')
        return
    log('Stopped after three portal responses.')


if __name__ == '__main__':
    with REPORT.open('w', encoding='utf-8') as report:
        def record(message):
            print(message, flush=True)
            print(message, file=report, flush=True)

        try:
            check(record)
        except (OSError, ValueError):
            record('Could not run curl or parse the redirect.')
    print(f'Report saved to {REPORT}')
