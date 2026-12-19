#!/usr/bin/env python3
"""Summarize campus login history from local logs without replaying requests."""
import argparse
import os
import re
import sys
from collections import Counter, defaultdict, deque
from datetime import datetime
from statistics import mean, median

WAITS = {'Waiting 2s after unbind.': 2, 'Waiting 3s after CAS sign-out.': 3}
LINE = re.compile(r'^(?:(\d{4}-\d\d-\d\d) )?(\d\d:\d\d:\d\d(?:\.\d{3})?)\s+(?:\[(?:debug|info)\]\s+)?(.*)$')


def events(lines):
    day = 0
    previous = None
    for line in lines:
        match = LINE.match(line)
        if not match:
            continue
        date, clock, message = match.groups()
        try:
            stamp = datetime.fromisoformat((date or '2000-01-01') + 'T' + clock)
        except ValueError:
            continue
        ms = ((stamp.toordinal() * 24 + stamp.hour) * 3600 +
              stamp.minute * 60 + stamp.second) * 1000 + stamp.microsecond // 1000
        if not date and previous is not None and ms + day < previous - 43200000:
            day += 86400000
        previous = ms + day
        yield previous, message.strip(), '.' in clock


def timings(rows):
    """Bash logs paired timestamps; PowerShell reports stopwatch readings."""
    pending = {}
    for t, message in rows:
        start = re.fullmatch(r'\[timing\] start ([a-z-]+)', message)
        end = re.fullmatch(r'\[timing\] end ([a-z-]+) (\d+)', message)
        direct = re.fullmatch(r'\[timing\] ([a-z-]+) (\d+)ms (\d+)', message)
        if start:
            pending[start[1]] = t
        elif end and end[1] in pending:
            yield end[1], t - pending.pop(end[1]), int(end[2])
        elif direct:
            yield direct[1], int(direct[2]), int(direct[3])


def wait_summary(rows):
    waits = []
    for _, msg in rows:
        match = re.fullmatch(r'Waiting (\d+)ms \((unbind|logout|verification)\)\.', msg)
        if match:
            waits.append(int(match[1]))
    if not waits:
        return ''
    return f'{sum(waits)}ms scheduled across {len(waits)} check(s)'


def sessions(lines):
    signout, logout, login = [], [], []
    precise = False
    for t, msg, fine in events(lines):
        if login and msg in ('Signing out...', 'Contacting the campus portal...'):
            yield logout, login, precise
            login = []
        if msg == 'Signing out...':
            signout = [(t, msg)]
            signout_fine = fine
        elif msg == 'Contacting the campus portal...':
            logout = []
            if signout and signout[-1][1] == 'Signed out.' and 0 <= t - signout[-1][0] <= 2000:
                logout = signout
            signout = []
            login = [(t, msg)]
            precise = fine and (not logout or signout_fine)
        elif signout and signout[-1][1] != 'Signed out.':
            signout.append((t, msg))
            signout_fine &= fine
        elif login and not finished(login[-1][1]):
            login.append((t, msg))
            precise &= fine
    if login:
        yield logout, login, precise


def stage_markers(login):
    stages = [('Portal', login[0][0])]
    ports = []
    for t, msg in login:
        if msg == 'Signing in...':
            stages.append(('Sign-in', t))
        elif msg.startswith('CAS issued a ticket without'):
            stages.append(('SSO verification', t))
        elif msg.lower().startswith('ticket was seen but the probe'):
            stages.append(('Sign-in retry', t))
        elif msg == 'Checking internet access...':
            stages.append(('Verification', t))
        elif re.fullmatch(r'Trying portal port [0-9]{1,5}', msg):
            ports.append(msg.split()[-1])
    end, last = login[-1]
    if finished(last):
        stages.append(('End', end))
    return stages, ports


def report(lines):
    latest = deque(sessions(lines), maxlen=1)
    if not latest:
        return 'No recent login found in this log.'
    logout, login, precise = latest[0]
    def elapsed(ms):
        if ms < 0:
            return 'clock changed'
        if not ms:
            return 'same timestamp'
        return f'{ms}ms' if precise else f'{ms // 1000}s'

    result = ['Latest login | ' + ('millisecond timestamps' if precise else 'approximate times (1s resolution)')]
    if logout:
        fixed = sum(WAITS.get(msg, 0) for _, msg in logout)
        note = wait_summary(logout) or (f'{fixed}s fixed wait' if fixed else 'wait not logged')
        result.append(f'Adjacent sign-out: {elapsed(logout[-1][0] - logout[0][0])} ({note})')
        if any(msg.startswith('Campus portal confirmed.') for _, msg in logout):
            requested = any('CAS sign-out requested,' in msg for _, msg in logout)
            action = 'requested' if requested else 'not requested'
            result.append(f'Campus sign-out confirmed. CAS sign-out {action}. CAS session unverified.')
        elif any(msg.startswith('Internet still reachable.') for _, msg in logout):
            result.append('Still online after unbind; CAS sign-out followed.')
    stages, ports = stage_markers(login)
    end, last = login[-1]
    for (label, a), (_, b) in zip(stages, stages[1:]):
        result.append(f'{label}: {elapsed(b-a)}')
    if finished(last):
        result.append(f'Login total: {elapsed(end - login[0][0])}')
        if logout:
            result.append(f'Reconnect total: {elapsed(end - logout[0][0])}')
    for title, rows in [('Sign-out', logout), ('Login', login)]:
        requests = []
        for name, ms, rc in timings(rows):
            suffix = f' (curl exit {rc})' if rc else ''
            requests.append(f'{name} {elapsed(ms)}{suffix}')
        if requests:
            result.append(title + ' requests: ' + ', '.join(requests))
    if ports:
        result.append('Ports attempted: ' + ' -> '.join(ports))
    if any(m.startswith('Checking the portal page for alternative') for _, m in login):
        result.append('Portal HTML fallback triggered.')
    if any(m.startswith('CAS issued a ticket') for _, m in login):
        result.append('CAS ticket observed.')
    checks = sum(msg == 'Waiting 2s before verification.' for _, msg in login)
    adaptive = wait_summary(login)
    if adaptive:
        result.append(f'Verification waits: {adaptive}')
    elif checks:
        result.append(f'Planned verification waits: {checks} x 2s')
    elif any(label == 'Verification' for label, _ in stages):
        result.append('Verification waits not logged.')
    result.append('Result: ' + (finished(last) or 'incomplete or unrecognized'))
    return '\n'.join(result)


def finished(message):
    for prefix, outcome in [('Connected.', 'online'), ('Already online.', 'already online'),
                            ('ERROR:', 'error'), ('Could not confirm internet', 'unconfirmed'),
                            ('dry run', 'dry run'), ('dry-run', 'dry run')]:
        if message.lower().startswith(prefix.lower()):
            return outcome


def first_checks(logout, login, outcome):
    """Count completed adaptive checks, including failures and SSO fallback."""
    unbind = sum(msg.endswith('ms (unbind).') for _, msg in logout)
    cas = sum(msg.endswith('ms (logout).') for _, msg in logout)
    if unbind:
        yield 'MAC unbind', unbind == 1 and not cas
    if cas:
        yield 'CAS sign-out', cas == 1
    checks = 0
    for _, msg in login:
        if msg.endswith('ms (verification).'):
            checks += 1
        elif checks and msg.lower().startswith('ticket was seen but the probe'):
            yield 'Verification', False
            checks = 0
    if checks and outcome in ('online', 'unconfirmed'):
        yield 'Verification', outcome == 'online' and checks == 1


def stats(lines, limit=20):
    recent = deque(sessions(lines), maxlen=limit)
    if not recent:
        return 'No recent login found in this log.'
    outcomes = Counter()
    groups = defaultdict(lambda: defaultdict(list))
    checks = defaultdict(list)
    for logout, login, fine in recent:
        outcome = finished(login[-1][1]) or 'incomplete'
        outcomes[outcome] += 1
        for name, ok in first_checks(logout, login, outcome):
            checks[name].append(ok)
        if outcome != 'online':
            continue
        rows = logout + login
        if any(b < a for (a, _), (b, _) in zip(rows, rows[1:])):
            outcomes['clock changes excluded'] += 1
            continue
        mode = 'Adaptive' if wait_summary(login) else 'Fixed / unknown'
        data = groups[mode + (' | ms' if fine else ' | seconds (coarse)')]
        unit = 1 if fine else 1000
        end = login[-1][0]
        if logout:
            data['Sign-out'].append((logout[-1][0] - logout[0][0]) / unit)
            data['Reconnect total'].append((end - logout[0][0]) / unit)
        data['Login total'].append((end - login[0][0]) / unit)
        markers, _ = stage_markers(login)
        for (name, start), (_, stop) in zip(markers, markers[1:]):
            data[name].append((stop - start) / unit)

    result = [f'Latest {len(recent)} login attempts',
              ' | '.join(f'{key}: {value}' for key, value in outcomes.items())]
    for group, data in groups.items():
        result.extend(['', group + ' | successful logins',
                       f'{"Stage":<18} {"N":>4} {"Mean":>9} {"Median":>9} {"Min":>9} {"Max":>9}'])
        for name, sample in data.items():
            result.append(f'{name:<18} {len(sample):4} {mean(sample):9.1f} {median(sample):9.1f}'
                          f' {min(sample):9.0f} {max(sample):9.0f}')
    result.extend(['', 'First-check success | adaptive only'])
    for name in ('MAC unbind', 'CAS sign-out', 'Verification'):
        values = checks[name]
        rate = f'{sum(values)}/{len(values)} ({mean(values):.1%})' if values else 'no data'
        result.append(f'{name}: {rate}')
    return '\n'.join(result)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('log', nargs='?', default=os.getenv('CAMPUS_LOG') or os.path.join(
                            os.environ['TEMP'] if os.name == 'nt' else '/tmp', 'campus-sso-login.log'),
                        help='log path, or - for pasted terminal output')
    parser.add_argument('--stats', action='store_true', help='summarize recent login attempts')
    parser.add_argument('--last', type=int, help='number of attempts for --stats (default 20)')
    args = parser.parse_args()
    if args.last is not None and (not args.stats or args.last < 1):
        parser.error('--last requires --stats and a positive number')
    def render(lines):
        return stats(lines, args.last or 20) if args.stats else report(lines)

    try:
        if args.log == '-':
            print(render(sys.stdin))
        else:
            with open(args.log, encoding='utf-8', errors='replace') as stream:
                print(render(stream))
    except OSError as error:
        parser.error(error.strerror)
