#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""LIVE6B.1 connected TCP transport boundary; runtime separate."""
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def require(condition, message):
    if not condition:
        raise ValueError(message)


def main():
    source = (ROOT / 'src/core/tcp_ciphertext.cpp').read_text()
    header = (ROOT / 'include/knetsentry/core/tcp_ciphertext.hpp').read_text()
    for token in ('!authorized', 'Protocol::Telemetry', 'State::Handshake', 'SO_PROTOCOL',
                  'IPPROTO_TCP', 'getpeername', 'getsockname', 'FD_CLOEXEC', 'MSG_NOSIGNAL',
                  'MSG_DONTWAIT', 'byte_budget - sent_', 'byte_budget - received_',
                  'steady_clock::now() >= deadline_', 'session_.abort()', '::close(fd_)',
                  'out_begin_ == out_end_', 'in_begin_ == in_end_', 'Status::WouldBlock'):
        require(token in source, 'missing transport guard: ' + token)
    require(source.count('::send(') == 1 and source.count('::recv(') == 1, 'unbounded socket work')
    for token in ('::socket(', '::bind(', '::listen(', '::connect(', 'getaddrinfo(', 'system('):
        require(token not in source, 'unexpected socket creation authority: ' + token)
    require('512 * 1024' in header and 'seconds(20)' in header, 'missing fixed budgets')
    require('tcp_ciphertext.cpp' in (ROOT / 'src/core/CMakeLists.txt').read_text(), 'missing native source')
    require('tcp_ciphertext.cpp' in (ROOT / 'scripts/verify_m12_hardening.py').read_text(), 'missing hardening inventory')
    test = (ROOT / 'tests/enrollment_m44.cpp').read_text()
    for token in ('INADDR_LOOPBACK', 'live6_tcp(fixture);', 'LIVE6B sticky withdrawal',
                  'LIVE6B lost ACK evidence', 'LIVE6B retry changed evidence', 'LIVE6B revocation',
                  'LIVE6B.1 real TCP TLS receipt, lost ACK retry, tuple denial, withdrawal, EOF and revocation: PASS'):
        require(token in test, 'missing TCP regression: ' + token)
    require('LIVE_ENDPOINT_TCP_LIVE6B1.md' in (ROOT / 'docs/README.md').read_text(), 'missing documentation')
    print('LIVE6B.1 bounded connected TCP transport: PASS (runtime separate)')


if __name__ == '__main__':
    main()
