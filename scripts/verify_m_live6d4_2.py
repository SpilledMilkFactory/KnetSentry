#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""Scoped source contract; actual isolated runtime is a separate required gate."""
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def read(path):
    return (ROOT / path).read_text()


def main():
    owner = read('src/service/manager_ingress.cpp')
    manager = read('apps/manager/main.cpp')
    ipc = read('src/service/local_ipc.cpp')
    for token in ('O_NOFOLLOW', 'O_NONBLOCK', 'st_nlink != 1', 'current_directory',
                  'read_file(profile.value, "ingress.conf", profile_cap) != policy',
                  'lookup.pin != p.pin', 'core::live_lan::valid(binding)', 'peer == network',
                  'SO_BINDTODEVICE', 'bound_device(accepted.value', '::accept4(',
                  'std::chrono::seconds(1)', 'tls::Protocol::Telemetry',
                  'agent::JournalMode::Metadata', 'agent::DeliveryReceiver', 'tls::TcpCiphertext',
                  'if (!current()) return false', '::geteuid() == 0'):
        if token not in owner:
            raise ValueError('missing ingress boundary: ' + token)
    if not owner.index('audit.record(AuditEvent::IngressAuthorized)') < owner.index('::socket(') < owner.index('::bind('):
        raise ValueError('listener authorization ordering')
    if not owner.index('audit_.record(AuditEvent::IngressReceiptAuthorized)') < owner.index('sink.commit(') < owner.index('audit_.record(AuditEvent::IngressReceiptCommitted)'):
        raise ValueError('receipt audit ordering')
    for forbidden in ('::connect(', 'SO_REUSEADDR', 'SO_REUSEPORT', 'getaddrinfo(', 'enrollment::approve('):
        if forbidden in owner:
            raise ValueError('unexpected manager network authority: ' + forbidden)
    for token in ('--ingress-profile', '!index_pending || enrollment_dir.empty()', 'std::filesystem::equivalent',
                  'ingress.start(ingress_profile, enrollment_dir, *event_store, audit)', 'ipc.set_ingress(ingress)', 'ingress.stop()'):
        if token not in manager:
            raise ValueError('missing executable boundary: ' + token)
    if not ipc.index('::read(signal_fd_') < ipc.index('ingress_->step()'):
        raise ValueError('signal priority')
    for path, token in (('src/service/CMakeLists.txt', 'manager_ingress.cpp'),
                        ('scripts/verify_m12_hardening.py', 'manager_ingress.cpp'),
                        ('tests/event_explorer_runtime_m68.py', 'LIVE6D.4.2 executable incomplete ingress authorization refusal: PASS'),
                        ('scripts/live_manager_ingress_fixture.py', 'LIVE6D.4.2 isolated manager TCP TLS receipt, searchable evidence and withdrawal: PASS'),
                        ('docs/README.md', 'LIVE_MANAGER_INGRESS_LIVE6D4_2.md')):
        if token not in read(path):
            raise ValueError('missing registration: ' + path)
    print('LIVE6D.4.2 manager ingress source contract: PASS (runtime separate)')


if __name__ == '__main__':
    main()
