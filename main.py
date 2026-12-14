#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Sentience: read-only Linux resource pressure intelligence."""
import argparse
import datetime as dt
import json
import math
import os
from pathlib import Path
import sys
import time
import tempfile
from collections import deque

VERSION = '0.1.0'
PROC = Path('/proc')
CGROUP = Path('/sys/fs/cgroup')
RESOURCES = ('cpu', 'memory', 'io')


def read(path):
    try:
        return path.read_text().strip()
    except OSError:
        return None


def pressure(path):
    """Parse PSI without treating missing interfaces as zero pressure."""
    result = {}
    for line in (read(path) or '').splitlines():
        fields = line.split()
        if not fields or fields[0] not in ('some', 'full'):
            continue
        try:
            values = dict(item.split('=', 1) for item in fields[1:])
            row = {key: float(values[key]) for key in ('avg10', 'avg60', 'avg300')}
            row['total'] = int(values['total'])
            if all(math.isfinite(v) and v >= 0 for v in row.values()):
                result[fields[0]] = row
        except (ValueError, KeyError):
            continue
    return result


def counters(path, colon=False):
    result = {}
    for line in (read(path) or '').splitlines():
        fields = line.replace(':', ' ', 1).split() if colon else line.split()
        if len(fields) >= 2:
            try:
                result[fields[0]] = int(fields[1])
            except ValueError:
                pass
    return result


def cpu_ticks():
    line = (read(PROC / 'stat') or '').splitlines()
    if not line or not line[0].startswith('cpu '):
        return []
    try:
        return [int(x) for x in line[0].split()[1:9]]
    except ValueError:
        return []


def collect_group(path):
    try:
        identity = path.stat().st_ino
    except OSError:
        return None
    return {
        'inode': identity,
        'pressure': {r: pressure(path / (r + '.pressure')) for r in RESOURCES},
        'cpu': counters(path / 'cpu.stat'),
        'memory_events': counters(path / 'memory.events'),
        'memory_stat': counters(path / 'memory.stat'),
        'memory_current': read(path / 'memory.current'),
        'memory_max': read(path / 'memory.max'),
        'cpu_max': read(path / 'cpu.max'),
        'io_stat': read(path / 'io.stat'),
    }


def group_paths(limit):
    if not limit or not (CGROUP / 'cgroup.controllers').exists():
        return
    count = 0
    for root, dirs, _ in os.walk(CGROUP, followlinks=False):
        dirs.sort()
        yield Path(root)
        count += 1
        if count >= limit:
            return


def collect(limit=0):
    start = time.monotonic_ns()
    psi = {r: pressure(PROC / 'pressure' / r) for r in RESOURCES}
    stamp = (start + time.monotonic_ns()) // 2
    vm = counters(PROC / 'vmstat')
    mem = counters(PROC / 'meminfo', colon=True)
    groups = {}
    for path in group_paths(limit):
        before = time.monotonic_ns()
        group = collect_group(path)
        if group is not None:
            group['monotonic_ns'] = (before + time.monotonic_ns()) // 2
            groups['/' + str(path.relative_to(CGROUP)).removeprefix('.')] = group
    return {
        'schema': 1, 'version': VERSION,
        'timestamp': dt.datetime.now(dt.timezone.utc).isoformat(),
        'boot_id': read(PROC / 'sys/kernel/random/boot_id'),
        'kernel': os.uname().release, 'monotonic_ns': stamp,
        'pressure': psi, 'vmstat': vm, 'meminfo_kib': mem,
        'cpu_ticks': cpu_ticks(), 'loadavg': read(PROC / 'loadavg'),
        'groups': groups, 'group_limit': limit,
    }


def differences(old, new):
    return {k: v - old[k] for k, v in new.items()
            if k in old and isinstance(v, int) and isinstance(old[k], int) and v >= old[k]}


def pressure_delta(old, new, seconds):
    result = {}
    for resource, modes in new.items():
        for mode, row in modes.items():
            previous = old.get(resource, {}).get(mode)
            if previous is None or row['total'] < previous['total']:
                continue
            result[resource + '.' + mode] = (row['total'] - previous['total']) / (seconds * 10000)
    return result


def compare(old, new):
    same_boot = bool(old.get('boot_id')) and old['boot_id'] == new.get('boot_id')
    seconds = (new['monotonic_ns'] - old['monotonic_ns']) / 1e9
    valid = same_boot and seconds > 0
    averages = {}
    for r, modes in new['pressure'].items():
        for mode, row in modes.items():
            previous = old['pressure'].get(r, {}).get(mode)
            if previous:
                averages[r + '.' + mode] = row['avg10'] - previous['avg10']
    result = {'seconds': seconds if valid else None, 'same_boot': same_boot,
              'avg10_change_percentage_points': averages, 'stall_pct': {},
              'vmstat_per_second': {}, 'groups': {}, 'cpu_busy_pct': None}
    if not valid:
        return result
    result['stall_pct'] = pressure_delta(old['pressure'], new['pressure'], seconds)
    result['vmstat_per_second'] = {k: v / seconds for k, v in differences(old['vmstat'], new['vmstat']).items()}
    a, b = old['cpu_ticks'], new['cpu_ticks']
    if len(a) == len(b) == 8:
        ticks = [y-x for x,y in zip(a,b)]
        if min(ticks) >= 0 and sum(ticks):
            result['cpu_busy_pct'] = 100 * (sum(ticks)-ticks[3]-ticks[4])/sum(ticks)
    for name, group in new['groups'].items():
        previous = old['groups'].get(name)
        if not previous or previous['inode'] != group['inode']:
            continue
        elapsed = (group['monotonic_ns'] - previous['monotonic_ns']) / 1e9
        if elapsed <= 0:
            continue
        result['groups'][name] = {
            'stall_pct': pressure_delta(previous['pressure'], group['pressure'], elapsed),
            'cpu_delta': differences(previous['cpu'], group['cpu']),
            'memory_event_delta': differences(previous['memory_events'], group['memory_events']),
        }
    return result


def findings(snapshot, delta, threshold):
    result = []
    for r, modes in snapshot['pressure'].items():
        if not modes:
            result.append(f'{r}: PSI unavailable')
        for mode, row in modes.items():
            if r == 'cpu' and mode == 'full':
                continue  # system-wide CPU full is not meaningful
            if row['avg10'] >= threshold:
                result.append(f'{r}.{mode}: elevated 10s pressure ({row["avg10"]:.2f}%)')
    if delta:
        active = [r for r in RESOURCES if delta['stall_pct'].get(r+'.some', 0) >= threshold]
        if len(active) > 1:
            result.append('Concurrent pressure: ' + ', '.join(active) + ' (not proof of causation)')
        for name, group in delta['groups'].items():
            for key in ('oom', 'oom_kill', 'high', 'max'):
                value = group['memory_event_delta'].get(key, 0)
                if value:
                    result.append(f'{name}: memory.events {key} +{value}')
    return result


def bar(value, width=24):
    filled = round(max(0, min(100, value)) * width / 100)
    return '█' * filled + '░' * (width-filled)


def render(snapshot, delta, threshold, history=()):
    lines = [f'SENTIENCE // {VERSION}  |  RESOURCE PRESSURE INTELLIGENCE',
             '─'*76, f'{snapshot["timestamp"]}  |  Linux {snapshot["kernel"]}',
             '', f'{"RESOURCE":<15} {"AVG10":>8} {"AVG60":>8} {"AVG300":>8}  {"STALL WINDOW":>13}']
    for r, modes in snapshot['pressure'].items():
        if not modes:
            lines.append(f'{r:<15} unavailable')
        for mode, row in modes.items():
            key = r+'.'+mode
            if key == 'cpu.full':
                continue
            value = (delta or {}).get('stall_pct', {}).get(key)
            window = f'{value:.2f}%' if value is not None else '—'
            lines.append(f'{key:<15} {row["avg10"]:8.2f} {row["avg60"]:8.2f} {row["avg300"]:8.2f}  {window:>13}')
            lines.append('  '+bar(row['avg10']))
    mem = snapshot['meminfo_kib']
    lines += ['', 'SYSTEM CONTEXT', f'Load: {snapshot["loadavg"] or "unavailable"}']
    if 'MemAvailable' in mem:
        lines.append(f'Memory available: {mem["MemAvailable"]/1024:.1f} MiB')
    if delta:
        busy = delta['cpu_busy_pct']
        if busy is not None:
            lines.append(f'CPU busy (excluding iowait): {busy:.2f}%')
        for key in ('pgfault','pgmajfault','pgscan_kswapd','pgscan_direct','pgsteal_kswapd','pswpin','pswpout','oom_kill'):
            if key in delta['vmstat_per_second']:
                lines.append(f'  {key:<22} {delta["vmstat_per_second"][key]:10.2f}/s')
    if history:
        lines += ['', 'RECENT PRESSURE // interval some stall %']
        for r in RESOURCES:
            values = [d.get(r+'.some') for d in history]
            lines.append(f'{r:<8} '+''.join('·' if v is None else '▁▂▃▄▅▆▇█'[min(7,int(max(0,v)*8/100))] for v in values))
    if snapshot['groups']:
        lines += ['', f'CGROUP V2 // {len(snapshot["groups"])} scanned (limit {snapshot["group_limit"]})']
        ranked = sorted(snapshot['groups'].items(), key=lambda item: max((m.get('some',{}).get('avg10',0) for m in item[1]['pressure'].values()), default=0), reverse=True)
        for name, group in ranked[:15]:
            metrics = '  '.join(f'{r}={group["pressure"][r].get("some",{}).get("avg10","—")}' for r in RESOURCES)
            lines.append(f'{name}  {metrics}')
    lines += ['', 'SIGNALS (heuristic, not health verdicts)']
    lines.extend(findings(snapshot, delta, threshold) or ['No threshold crossings in available metrics.'])
    lines.append('─'*76)
    return '\n'.join(lines)


def save(path, data):
    path = Path(path)
    with tempfile.NamedTemporaryFile(mode='w', dir=path.parent, delete=False) as handle:
        temporary = Path(handle.name)
        try:
            json.dump(data, handle, indent=2, allow_nan=False)
            handle.write('\n')
            handle.flush()
            os.fsync(handle.fileno())
            os.replace(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)


def load(path):
    with open(path) as handle:
        data = json.load(handle)
    if not isinstance(data, dict) or data.get('schema') != 1:
        raise ValueError('unsupported snapshot schema')
    for key in ('pressure','vmstat','groups','cpu_ticks','monotonic_ns'):
        if key not in data:
            raise ValueError('missing snapshot field: '+key)
    return data


def positive(value):
    number = float(value)
    if not math.isfinite(number) or number <= 0:
        raise argparse.ArgumentTypeError('must be positive and finite')
    return number


def nonnegative(value):
    number = int(value)
    if number < 0:
        raise argparse.ArgumentTypeError('must be nonnegative')
    return number


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--version', action='version', version=VERSION)
    parser.add_argument('action', nargs='?', default='scan', choices=('scan','sample','dashboard','snapshot','compare'))
    parser.add_argument('files', nargs='*')
    parser.add_argument('--interval', type=positive, default=2)
    parser.add_argument('--count', type=nonnegative, default=0, help='dashboard frames; zero means continuous')
    parser.add_argument('--cgroups', type=nonnegative, default=0, metavar='LIMIT')
    parser.add_argument('--threshold', type=positive, default=10)
    parser.add_argument('--json', action='store_true')
    args = parser.parse_args()
    if args.threshold > 100:
        parser.error('threshold must be <= 100')
    expected = {'snapshot': (1,), 'compare': (1,2)}.get(args.action,(0,))
    if len(args.files) not in expected:
        parser.error('incorrect number of snapshot filenames')
    if args.action == 'compare':
        old = load(args.files[0])
        new = load(args.files[1]) if len(args.files)==2 else collect(args.cgroups)
        print(json.dumps(compare(old,new), indent=2, allow_nan=False))
        return
    current = collect(args.cgroups)
    if args.action == 'snapshot':
        save(args.files[0], current)
        return
    if args.action == 'scan':
        print(json.dumps(current, indent=2) if args.json else render(current,None,args.threshold))
        return
    history = deque(maxlen=40)
    count = 1 if args.action == 'sample' else args.count
    frame = 0
    while not count or frame < count:
        time.sleep(args.interval)
        new = collect(args.cgroups)
        delta = compare(current,new)
        history.append(delta['stall_pct'])
        if args.json:
            print(json.dumps({'snapshot':new,'delta':delta,'signals':findings(new,delta,args.threshold)}, allow_nan=False), flush=True)
        else:
            if args.action == 'dashboard' and sys.stdout.isatty() and os.getenv('TERM') != 'dumb':
                print('\033[2J\033[H',end='')
            print(render(new,delta,args.threshold,history), flush=True)
        current = new
        frame += 1


if __name__ == '__main__':
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(130)
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f'sentience: {error}', file=sys.stderr)
        sys.exit(1)
