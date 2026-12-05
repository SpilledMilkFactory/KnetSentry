#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""LIVE1 source registration and bounded observation separation."""
from pathlib import Path
from verify_m17_suites import CORE_TESTS, NONSAN_DESKTOP_TESTS

ROOT = Path(__file__).resolve().parent.parent


def require(condition, label):
    if not condition:
        raise ValueError(label)


def main():
    native = (ROOT / 'src/core/live_lan.cpp').read_text()
    model = (ROOT / 'apps/desktop/live_lan_model.cpp').read_text()
    main_cpp = (ROOT / 'apps/desktop/main.cpp').read_text()
    qml = (ROOT / 'apps/desktop/Main.qml').read_text()
    controller = (ROOT / 'apps/desktop/daemon_control.cpp').read_text()
    for item in ('!approved || !valid(binding) || !current(binding)', '/proc/net/dev', '/proc/net/arp',
                 '/proc/net/tcp', 'max_neighbors = 128', 'max_rows = 4096', 'private_segment',
                 '!current(binding)', 'peer_in_scope'):
        require(item in native, 'missing acquisition boundary: ' + item)
    for item in ('socket(', 'connect(', 'sendto(', 'recvfrom(', 'recvmsg(', 'system(', 'popen('):
        require(item not in native, 'unexpected network acquisition or subprocess: ' + item)
    require(native.count('AF_PACKET') == 1 and 'entry->ifa_addr->sa_family != AF_PACKET' in native,
            'AF_PACKET permitted only for read-only interface address classification')
    for item in ('!enabled_ || !ready_ || active()', 'topology_->check_changes()', 'timer_.stop()',
                 'details_.clear()', 'binding_.reset()', 'ms <= 10000'):
        require(item in model, 'missing session or invalidation boundary: ' + item)
    for item in ('const bool plain_launch = argc == 1', 'live_session || lifecycle_test', 'liveLan.stop()',
                 'control.shutdown()', 'self-test-live-lifecycle'):
        require(item in main_cpp, 'missing lifecycle boundary: ' + item)
    require('const auto graphical_platform = QGuiApplication::platformName();' in main_cpp and
            'const int platform_motion_duration = root->property("platformMotionDuration").toInt();' in main_cpp,
            'graphical platform and motion duration must have distinct local names')
    require('PR_SET_PDEATHSIG, SIGKILL' in controller and '::getppid() != parent_pid' in controller,
            'missing owned process death guard')
    require('Approve & start observations' in qml and 'LIVE SIEM UNAVAILABLE' in qml and
            'Partial local visibility only' in qml, 'scope or coverage presentation missing')
    require('knetsentry_live_lan_contract' in CORE_TESTS and
            'knetsentry_gui_live_lifecycle' in NONSAN_DESKTOP_TESTS, 'missing CTest registration')
    require('LIVE_LAN_INTEGRATION_LIVE1.md' in (ROOT / 'docs/README.md').read_text(), 'documentation missing')
    print('LIVE1 local scope and owned lifecycle source contract: PASS (runtime qualification separate)')


if __name__ == '__main__':
    main()
