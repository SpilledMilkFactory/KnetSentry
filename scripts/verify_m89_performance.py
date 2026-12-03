#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""M8.9 registration and measurement contract; actual runtime is separate."""
from contextlib import redirect_stdout
import importlib.util
import io
from pathlib import Path
import subprocess
from verify_m17_suites import NONSAN_DESKTOP_TESTS

ROOT = Path(__file__).resolve().parent.parent


def require(condition, message):
    if not condition:
        raise ValueError('M8.9: ' + message)


def verify_metrics_contract():
    spec = importlib.util.spec_from_file_location('gui_performance_m89', ROOT / 'tests/gui_performance_m89.py')
    require(spec is not None and spec.loader is not None, 'metrics harness import')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    valid = (b'M8.9 metrics: navigation_samples=37 navigation_p95_ms=10 filter_samples=12 filter_p95_ms=1 '
             b'query_samples=24 query_p95_ms=45 frame_samples=100 frame_p95_ms=22 peak_rss_kib=200000 '
             b'device_pixel_ratio=1.5\n' + module.MARKER + b'\n' +
             b''.join(b'LIVE5 navigation: destination=' + route + b' ms=10\n' for route in module.EXPECTED_ROUTES))
    cases = (
        (valid, 0, 1.5, True),
        (valid + module.MARKER + b'\n', 0, 1.5, False),
        (module.MARKER + b'\n', 0, 1.5, False),
        (valid.replace(b'10 filter', b'nan filter'), 0, 1.5, False),
        (valid.replace(b'10 filter', b'201 filter').replace(b'ms=10\n', b'ms=201\n'), 0, 1.5, False),
        (valid.replace(b'destination=assets', b'destination=private'), 0, 1.5, False),
        (valid.replace(b'ms=10\n', b'ms=nan\n'), 0, 1.5, False),
        (valid.replace(b'ms=10\n', b'ms=11\n'), 0, 1.5, False),
        (valid.replace(b'frame_samples=100', b'frame_samples=59'), 0, 1.5, False),
        (valid.replace(b'frame_p95_ms=22', b'frame_p95_ms=51'), 0, 1.5, False),
        (valid.replace(b'200000', b'1048577'), 0, 1.5, False),
        (valid.replace(b'query_p95_ms=45', b'query_p95_ms=3001'), 0, 1.5, False),
        (valid, 0, 1.0, False),
        (valid, 1, 1.5, False),
    )
    for output, code, scale, expected in cases:
        captured = io.StringIO()
        result = subprocess.CompletedProcess([], code, output,
                                             b'M8.9 performance self-test: FAIL budget\nPRIVATE_SENTINEL\n')
        actual = True
        try:
            with redirect_stdout(captured):
                module.verify_result(result, scale)
        except ValueError as exc:
            actual = False
            require('PRIVATE_SENTINEL' not in str(exc), 'raw diagnostic disclosure')
        require(actual == expected and 'PRIVATE_SENTINEL' not in captured.getvalue(), 'metrics parser control')
    print('M8.9 numeric metrics parser: PASS (one positive, thirteen negative controls)')
    def observe(samples):
        observations = iter(samples)
        return module.quiet_window(lambda: next(observations), clock=lambda: 0.0)
    require(observe([(1.0, 2.0)] * 3) == (True, 3, 1.0, 2.0), 'quiet host window')
    require(observe([(1.0, 2.0)] * 2 + [(25.0, 2.0)] + [(1.0, 2.0)] * 3) ==
            (True, 6, 25.0, 2.0), 'scheduler delay resets quiet window')
    require(observe([(1.0, 2.0)] * 2 + [(1.0, 30.0)] + [(1.0, 2.0)] * 3) ==
            (True, 6, 1.0, 30.0), 'CPU pressure resets quiet window')
    require(observe([(30.0, 40.0)] * 24) == (False, 24, 30.0, 40.0), 'bounded busy host observation')
    require(observe([(1.0, None)] * 3) == (True, 3, 1.0, None), 'unavailable PSI scheduler fallback')
    ticks = iter((0.0, 13.0))
    require(module.quiet_window(lambda: (30.0, 40.0), clock=lambda: next(ticks)) ==
            (False, 1, 30.0, 40.0), 'monotonic preflight deadline')
    require(module.pressure_percent(100, 150100, 1.0) == 15.0 and
            module.pressure_percent(100, 99, 1.0) is None and
            module.pressure_percent(None, 100, 1.0) is None and
            module.pressure_percent(100, 200, 0) is None, 'CPU pressure observation validation')
    print('UX19 M8.9 bounded host preflight and unchanged performance gate: PASS')


def main():
    desktop = (ROOT / 'apps/desktop/main.cpp').read_text()
    seed = (ROOT / 'tests/event_explorer_m68.cpp').read_text()
    harness = (ROOT / 'tests/gui_performance_m89.py').read_text()
    cmake = (ROOT / 'tests/CMakeLists.txt').read_text()
    require('knetsentry_gui_performance_runtime' in NONSAN_DESKTOP_TESTS, 'required inventory')
    for marker in ('NAME knetsentry_gui_performance_runtime', 'tests/gui_performance_m89.py',
                   'QSG_RENDER_LOOP=basic', 'performance" TIMEOUT 150'):
        require(marker in cmake, marker)
    for marker in ('StoragePolicy::record_ceiling == 128', 'populate(store, 128, false)',
                   'performance fixture requires an empty private directory'):
        require(marker in seed, marker)
    for marker in ('--self-test-performance',):
        require(marker in harness, marker)
    # GCC -Wshadow rejects the original parameter name, which hid DaemonControl control.
    require('const auto request = [&](const char* buttonProperty, int first, int stride)' in desktop and
            'root.property(buttonProperty).value<QObject*>()' in desktop, 'non-shadowing request parameter')
    for marker in ('self-test-performance', 'navigationP95 > 200.0', 'filterP95 > 200.0',
                   'frameP95 > 50.0', 'usage.ru_maxrss > 1048576L', 'QQuickWindow::afterRendering',
                   'intervals.size() < 60U', 'ticks == 100', 'cycle < 12', 'deadline.start(3000)',
                   'events.rowCount() != 8', 'keyboard_inspect(*window, root, "eventKeyboardList", 0)',
                   'currentPageCompact', 'currentEventNextButton'):
        require(marker in desktop, marker)
    for marker in ("counts['events_authorized'] == 48", 'digest(database) == initial',
                   'math.isfinite', 'mode=ro', '== (128, 128)', 'lines.count(MARKER) != 1',
                   'preexec_fn=unprivileged if DROP else None', 'for scale in (1.0, 1.5)',
                   'abs(dpr - scale) < 0.01', 'uri=True', 'M8.9 seed overwrite refusal'):
        require(marker in harness, marker)
    for marker in ('HOST_SAMPLE_LIMIT = 24', 'HOST_SAMPLE_SECONDS = 0.5', 'report_host(scale)',
                   'verify_result(result, scale)', 'nav_ms <= 200 and filter_ms <= 200',
                   'M8.9 host workload:', 'cpu_pressure_total()'):
        require(marker in harness, marker)
    require(harness.count("result = invoke(desktop, '--ipc-dir', ipc, '--self-test-performance', timeout=35)") == 1,
            'one actual performance invocation per scale; no measurement retry')
    require('GUI_PERFORMANCE_M89.md' in (ROOT / 'docs/README.md').read_text(), 'documentation index')
    verify_metrics_contract()
    print('M8.9 bounded GUI workload, measurement and registration contract: PASS (runtime separate)')


if __name__ == '__main__':
    main()
