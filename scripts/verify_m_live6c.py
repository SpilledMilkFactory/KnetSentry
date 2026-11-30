#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""LIVE6C device ingress owner source contract; runtime qualification separate."""
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def main():
    source = (ROOT / 'src/agent/device_ingress.cpp').read_text()
    header = (ROOT / 'include/knetsentry/agent/device_ingress.hpp').read_text()
    start, step = source.split('Result DeviceIngress::step', 1)
    for token in ('!approved || !plaintext', 'generation == 0U', 'port < 1024U',
                  'senders.size() > max_senders', 'core::live_lan::valid(binding)',
                  'sender == binding.address', 'sender == network', 'SO_BINDTODEVICE',
                  'SOCK_NONBLOCK | SOCK_CLOEXEC', 'SO_RCVBUF', 'actual > 64 * 1024',
                  'IP_PKTINFO', '::bind(', 'if (used_) return false'):
        if token not in start:
            raise ValueError('missing listener boundary: ' + token)
    if not start.index('!current()') < start.index('::socket(') < start.index('::bind('):
        raise ValueError('listener authority ordering')
    if not step.index('generation != generation_') < step.index('receive(fd_') < step.index('RateLimited'):
        raise ValueError('receive authority ordering')
    for token in ('next_receive_', 'next_sender_', 'false, local_', 'Trust::UnauthenticatedUdp',
                  'result.event->text_size != 0U', 'if (!current())', 'stop();'):
        if token not in step:
            raise ValueError('missing admission bound: ' + token)
    for token in ('milliseconds(20)', 'seconds(1)', 'DeviceIngress(const DeviceIngress&) = delete'):
        if token not in header:
            raise ValueError('missing owner contract: ' + token)
    for token in ('::connect(', '::sendto(', '::sendmsg(', 'getaddrinfo(', 'SO_REUSEADDR', 'SO_REUSEPORT'):
        if token in source:
            raise ValueError('unexpected network authority: ' + token)
    for path, token in (('src/agent/CMakeLists.txt', 'device_ingress.cpp'),
                        ('scripts/verify_m12_hardening.py', 'device_ingress.cpp'),
                        ('tests/syslog_ingestion_m94.cpp', 'LIVE6C device ingress policy and sticky denial: PASS'),
                        ('scripts/live_device_fixture.py', 'LIVE6C isolated authorized UDP ingress, rate limits and withdrawal: PASS'),
                        ('docs/README.md', 'LIVE_DEVICE_INGRESS_LIVE6C.md')):
        if token not in (ROOT / path).read_text():
            raise ValueError('missing ingress registration: ' + path)
    print('LIVE6C bounded device ingress owner: PASS (runtime separate)')


if __name__ == '__main__':
    main()
