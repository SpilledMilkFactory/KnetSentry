#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""Scoped executable device ingress contract; runtime qualification separate."""
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def read(path):
    return (ROOT / path).read_text()


def main():
    owner = read('src/service/manager_device.cpp')
    manager = read('apps/manager/main.cpp')
    ipc = read('src/service/local_ipc.cpp')
    for token in ('allow-unauthenticated-udp', 'O_NOFOLLOW', 'LOCK_EX | LOCK_NB',
                  'st_nlink == 1', 'capacity = 8192', 'Record = std::array<unsigned char, 128>',
                  'Trust::UnauthenticatedUdp', 'event.text_size != 0U', 'EVP_Q_digest',
                  'valid_record(record, i + 1)', 'expected != record', '::pwrite(', '::fdatasync(',
                  'actual != record', 'read_file(profile.value, "device.conf", 2048) == policy',
                  'event.policy_generation == generation', 'current() && topology()', '::geteuid() == 0'):
        if token not in owner:
            raise ValueError('missing device owner boundary: ' + token)
    if not owner.index('audit.record(AuditEvent::DeviceIngressAuthorized)') < owner.index('ingress.start('):
        raise ValueError('listener audit ordering')
    if not owner.index('audit.record(AuditEvent::DeviceReceiptAuthorized)') < owner.index('ledger.append(event)') < owner.index('audit.record(AuditEvent::DeviceReceiptCommitted)'):
        raise ValueError('receipt audit ordering')
    for forbidden in ('::socket(', '::connect(', '::sendto(', '::unlink(', '::ftruncate(', 'SqliteEventStore', 'DeliveryReceiver'):
        if forbidden in owner:
            raise ValueError('unexpected device owner authority: ' + forbidden)
    for token in ('--device-profile', '--device-evidence-dir', 'device-only mode',
                  'device.start(device_profile, device_evidence, audit)', 'ipc.set_device(device)', 'device.stop()'):
        if token not in manager:
            raise ValueError('missing executable boundary: ' + token)
    if not ipc.index('::read(signal_fd_') < ipc.index('device_->step()'):
        raise ValueError('signal priority')
    for path, token in (('src/service/CMakeLists.txt', 'manager_device.cpp'),
                        ('scripts/verify_m12_hardening.py', 'manager_device.cpp'),
                        ('tests/event_explorer_runtime_m68.py', 'LIVE6D.4.4 executable device configuration refusal: PASS'),
                        ('scripts/live_manager_device_fixture.py', 'LIVE6D.4.4 isolated manager UDP evidence, restart and withdrawal: PASS'),
                        ('docs/README.md', 'LIVE_MANAGER_DEVICE_LIVE6D4_4.md')):
        if token not in read(path):
            raise ValueError('missing registration: ' + path)
    print('LIVE6D.4.4 manager device source contract: PASS (runtime separate)')


if __name__ == '__main__':
    main()
