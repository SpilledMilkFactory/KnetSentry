#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""Scoped stored detection source contract; actual runtime is separate."""
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def main():
    ipc = (ROOT / 'src/service/local_ipc.cpp').read_text()
    manager = (ROOT / 'apps/manager/main.cpp').read_text()
    for token in ('--schedule-dir', 'ipc.enable_stored_detection', 'no ingress or indexing'):
        if token not in manager:
            raise ValueError('missing manager boundary: ' + token)
    detection = ipc[ipc.index('bool LocalIpcServer::detect_stored'):ipc.index('void LocalIpcServer::handle_client')]
    for token in ('!detection_current()', '!audit.persistent()', 'pending(0, std::nullopt, 1)',
                  'Coverage::Partial', 'ScheduleStatus::Replay', 'AlertResult::ExactRetry'):
        if token not in detection:
            raise ValueError('missing detection boundary: ' + token)
    order = ('AuditEvent::DetectionAuthorized', 'run_schedule(', 'consume_alerts(',
             'AuditEvent::DetectionPublished', 'acknowledge_schedule(', 'AuditEvent::DetectionCompleted')
    if [detection.index(t) for t in order] != sorted(detection.index(t) for t in order):
        raise ValueError('incorrect durable publication ordering')
    serve = ipc[ipc.index('bool LocalIpcServer::serve'):]
    if not serve.index('::read(signal_fd_') < serve.index('detect_stored(audit)') < serve.index('::accept4'):
        raise ValueError('shutdown priority')
    for token in ('O_NOFOLLOW', 'detection_fds_', 'detection_identity_', 'load_alert_profile(alert_directory_)',
                  'next_detection = Clock::now() + detection_interval'):
        if token not in ipc:
            raise ValueError('missing lifecycle boundary: ' + token)
    if 'LIVE6D.4.5 executable stored detection, exact replay, partial coverage and withdrawal: PASS' not in (ROOT / 'tests/alert_interface_runtime_m77.py').read_text():
        raise ValueError('missing runtime regression')
    if 'LIVE_MANAGER_DETECTION_LIVE6D4_5.md' not in (ROOT / 'docs/README.md').read_text():
        raise ValueError('missing documentation')
    print('LIVE6D.4.5 stored detection source contract: PASS (runtime separate)')


if __name__ == '__main__':
    main()
