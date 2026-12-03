#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""Bounded offscreen performance against a full, private synthetic event store."""
from collections import Counter
from contextlib import closing
import hashlib
import math
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'scripts'))
from check_m25_audit_runtime import DROP, UID, GID, private, ready, records, require, start
from check_m23_ipc_runtime import unprivileged

MARKER = b'M8.9 bounded GUI workload and responsiveness: PASS'
METRICS = re.compile(
    rb'M8[.]9 metrics: navigation_samples=(\d+) navigation_p95_ms=([^ ]+) '
    rb'filter_samples=(\d+) filter_p95_ms=([^ ]+) query_samples=(\d+) query_p95_ms=([^ ]+) '
    rb'frame_samples=(\d+) frame_p95_ms=([^ ]+) peak_rss_kib=(\d+) device_pixel_ratio=([^ ]+)')
ROUTE = re.compile(rb'LIVE5 navigation: destination=([a-z]+) ms=([^ ]+)')
ROUTES = (b'dashboard', b'assets', b'detections', b'alerts', b'investigations')
EXPECTED_ROUTES = tuple(route for cycle in range(12)
                        for route in (ROUTES[cycle % len(ROUTES)], b'settings', b'events')) + (b'dashboard',)


# Observe scheduler conditions outside the timed desktop workload. A busy
# host can delay every route without a GUI-specific regression. Never use
# these observations to waive the actual responsiveness or evidence gates.
HOST_SAMPLE_SECONDS = 0.5
HOST_SAMPLE_LIMIT = 24
HOST_QUIET_SAMPLES = 3
HOST_MAX_DELAY_MS = 20.0
HOST_MAX_PRESSURE_PERCENT = 15.0


def cpu_pressure_total():
    """Linux CPU PSI cumulative stalled microseconds, if exposed by the host."""
    try:
        with open('/proc/pressure/cpu', encoding='ascii') as source:
            for line in source.read(4096).splitlines():
                if line.startswith('some '):
                    fields = line.split()
                    totals = [field[6:] for field in fields if field.startswith('total=')]
                    if len(totals) == 1 and totals[0].isascii() and totals[0].isdigit():
                        return int(totals[0])
    except (OSError, ValueError):
        pass
    return None


def pressure_percent(before, after, seconds):
    if before is None or after is None or after < before or seconds <= 0:
        return None
    return 100.0 * (after - before) / (seconds * 1_000_000)


def sample_host():
    before = cpu_pressure_total()
    start = time.monotonic()
    time.sleep(HOST_SAMPLE_SECONDS)
    elapsed = time.monotonic() - start
    return (max(0.0, (elapsed - HOST_SAMPLE_SECONDS) * 1000),
            pressure_percent(before, cpu_pressure_total(), elapsed))


def quiet_window(sample=sample_host, clock=time.monotonic):
    # At most 24 observations / nominal 12 seconds; no benchmark retries.
    # Missing PSI is explicitly reported, with scheduler delay still sampled.
    start = clock()
    consecutive = 0
    peak_delay = 0.0
    peak_pressure = None
    for count in range(1, HOST_SAMPLE_LIMIT + 1):
        delay, pressure = sample()
        peak_delay = max(peak_delay, delay)
        if pressure is not None:
            peak_pressure = pressure if peak_pressure is None else max(peak_pressure, pressure)
        if delay <= HOST_MAX_DELAY_MS and (pressure is None or pressure <= HOST_MAX_PRESSURE_PERCENT):
            consecutive += 1
        else:
            consecutive = 0
        if consecutive >= HOST_QUIET_SAMPLES or clock() - start >= HOST_SAMPLE_LIMIT * HOST_SAMPLE_SECONDS:
            break
    return consecutive >= HOST_QUIET_SAMPLES, count, peak_delay, peak_pressure


def report_host(scale, sample=sample_host):
    quiet, count, delay, pressure = quiet_window(sample)
    psi = 'unavailable' if pressure is None else f'{pressure:.2f}'
    print(f'M8.9 host preflight: scale={scale} quiet={int(quiet)} samples={count} '
          f'peak_scheduler_delay_ms={delay:.3f} peak_cpu_pressure_percent={psi}', flush=True)
    # Even if a quiet window cannot be obtained, execute the workload once.
    # Persistent contention is not a PASS, a skip, or an excuse to relax a gate.


def verify_result(result, scale):
    lines = result.stdout.splitlines()
    matches = [match for line in lines if (match := METRICS.fullmatch(line))]
    stages = re.findall(rb'^M8[.]9 performance self-test: FAIL ([a-z-]{1,40})$', result.stderr, re.M)
    stage = stages[-1].decode('ascii') if stages else 'no-stage-marker'
    if len(matches) != 1:
        raise ValueError(f'M8.9 scale={scale} desktop exit={result.returncode}; stage={stage}')
    fields = matches[0].groups()
    nav, filters, queries, frames, rss = (int(fields[i]) for i in (0, 2, 4, 6, 8))
    nav_ms, filter_ms, query_ms, frame_ms, dpr = (float(fields[i]) for i in (1, 3, 5, 7, 9))
    require(all(math.isfinite(v) and v >= 0 for v in (nav_ms, filter_ms, query_ms, frame_ms, dpr)),
            'M8.9 invalid timings or display scale')
    # Print only parsed numeric aggregate metrics, including on budget failure.
    print(f'M8.9 metrics: navigation_samples={nav} navigation_p95_ms={nav_ms:.6g} '
          f'filter_samples={filters} filter_p95_ms={filter_ms:.6g} '
          f'query_samples={queries} query_p95_ms={query_ms:.6g} '
          f'frame_samples={frames} frame_p95_ms={frame_ms:.6g} peak_rss_kib={rss} device_pixel_ratio={dpr:.6g}',
          flush=True)
    require((nav, filters, queries) == (37, 12, 24) and 60 <= frames <= 512, 'M8.9 metric inventory')
    route_matches = [match for line in lines if (match := ROUTE.fullmatch(line))]
    require(tuple(match[1] for match in route_matches) == EXPECTED_ROUTES, 'LIVE5 navigation route inventory')
    try:
        route_ms = [float(match[2]) for match in route_matches]
    except ValueError:
        raise ValueError('LIVE5 invalid navigation timing') from None
    require(all(math.isfinite(value) and value >= 0 for value in route_ms), 'LIVE5 invalid navigation timing')
    require(math.isclose(sorted(route_ms)[35], nav_ms, rel_tol=1e-5, abs_tol=1e-5),
            'LIVE5 navigation trace disagrees with aggregate p95')
    for route in dict.fromkeys(EXPECTED_ROUTES):
        samples = [value for name, value in zip(EXPECTED_ROUTES, route_ms) if name == route]
        print(f'LIVE5 navigation: destination={route.decode("ascii")} samples={len(samples)} '
              f'max_ms={max(samples):.6g}', flush=True)
    require(abs(dpr - scale) < 0.01, 'M8.9 requested display scale not applied')
    require(nav_ms <= 200 and filter_ms <= 200 and query_ms <= 3000 and frame_ms <= 50 and 0 < rss <= 1048576,
            'M8.9 responsiveness or memory budget')
    if result.returncode or lines.count(MARKER) != 1:
        raise ValueError(f'M8.9 scale={scale} desktop exit={result.returncode}; stage={stage}')


def digest(path):
    return hashlib.sha256(path.read_bytes()).digest()


def main():
    os.umask(0o077)
    manager, probe, desktop = (Path(arg).resolve() for arg in sys.argv[1:])
    with tempfile.TemporaryDirectory(prefix='ks89-', dir='/var/tmp') as name:
        base = Path(name)
        if DROP:
            os.chown(base, UID, GID)
        ipc, store, audit, config = (private(base / part) for part in ('ipc', 'store', 'audit', 'config'))
        env = dict(os.environ, XDG_CONFIG_HOME=str(config), QT_QPA_PLATFORM='offscreen',
                   QT_QUICK_BACKEND='software', QT_QUICK_CONTROLS_STYLE='Basic', QSG_RENDER_LOOP='basic',
                   QT_SCALE_FACTOR_ROUNDING_POLICY='PassThrough')
        for key in ('QT_SCREEN_SCALE_FACTORS', 'QT_AUTO_SCREEN_SCALE_FACTOR', 'QT_ENABLE_HIGHDPI_SCALING',
                    'QT_DEVICE_PIXEL_RATIO', 'QT_FONT_DPI', 'QT_USE_PHYSICAL_DPI'):
            env.pop(key, None)

        def invoke(binary, *args, timeout):
            return subprocess.run([str(binary), *map(str, args)], env=env, capture_output=True,
                                  timeout=timeout, check=False, preexec_fn=unprivileged if DROP else None)

        seeded = invoke(probe, '--seed-performance', store, timeout=35)
        require(seeded.returncode == 0 and b'M8.9 full-capacity indexed fixture: PASS' in seeded.stdout,
                'M8.9 seed failed')
        database = store / 'events-m64.sqlite3'
        with closing(sqlite3.connect(database.as_uri() + '?mode=ro', uri=True)) as connection:
            require(connection.execute('SELECT count(*), count(time_ms) FROM events').fetchone() == (128, 128),
                    'M8.9 indexed record inventory')
            require(connection.execute('SELECT count(*) FROM evidence_integrity').fetchone() == (128,),
                    'M8.9 evidence commitment inventory')
        initial = digest(database)
        require(invoke(probe, '--seed-performance', store, timeout=8).returncode != 0 and
                digest(database) == initial, 'M8.9 seed overwrite refusal')
        proc = start(manager, ['--ipc-dir', str(ipc), '--audit-dir', str(audit), '--event-store-dir', str(store)])
        try:
            ready(proc)
            for scale in (1.0, 1.5):
                env['QT_SCALE_FACTOR'] = str(scale)
                report_host(scale)
                pressure_before = cpu_pressure_total()
                workload_start = time.monotonic()
                result = invoke(desktop, '--ipc-dir', ipc, '--self-test-performance', timeout=35)
                elapsed = time.monotonic() - workload_start
                pressure = pressure_percent(pressure_before, cpu_pressure_total(), elapsed)
                psi = 'unavailable' if pressure is None else f'{pressure:.2f}'
                print(f'M8.9 host workload: scale={scale} elapsed_s={elapsed:.3f} '
                      f'cpu_pressure_percent={psi}', flush=True)
                verify_result(result, scale)
        finally:
            proc.terminate()
            try:
                proc.communicate(timeout=8)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.communicate(timeout=5)
                raise
        require(proc.returncode == 0, 'M8.9 manager shutdown')
        counts = Counter(row['event'] for row in records(audit / 'service-audit.jsonl'))
        require(counts['events_authorized'] == 48, 'M8.9 explicit query count')
        require(not any(counts[event] for event in ('alerts_authorized', 'alert_acknowledge_authorized',
                                                   'alert_acknowledged', 'request_rejected')),
                'M8.9 unexpected security operation')
        require(digest(database) == initial, 'M8.9 evidence invariance')
        require(not (config / 'knetsentry-workspace').exists(), 'M8.9 performance changed workspace preferences')
        require(not (ipc / 'manager.sock').exists(), 'M8.9 socket cleanup')
        print('M8.9 full-capacity store, exact queries and evidence invariance: PASS')
        print(MARKER.decode('ascii'))


if __name__ == '__main__':
    main()
