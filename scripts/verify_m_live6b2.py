#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""LIVE6B.2 partial outbound owner source contract; runtime separate."""
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def main():
    source = (ROOT / 'src/agent/authorized_transport.cpp').read_text()
    for token in ('gate_.evaluate(proposal, generation_).candidate_in_scope()',
                  'gate_.check_changes()', 'core::live_lan::candidates()',
                  'labels.substr(0, 32)', 'labels.substr(32)', 'queue_.binding_ != identity_binding_',
                  'credentials.role != identity::Role::Agent', 'credentials.peer_pin != manager_',
                  'SOCK_NONBLOCK | SOCK_CLOEXEC', 'SO_BINDTODEVICE', '::getsockopt(',
                  '::bind(', '::connect(', 'SO_ERROR', '::poll(&descriptor, 1, 0)',
                  'elapsed >= tls::TcpCiphertext::lifetime', 'transport_->step(authorized(current_manager))',
                  'sender_->step(current_manager, authorized(current_manager), now)',
                  'tls::State::Trusted', 'sender_.reset()', 'transport_.reset()', '::close(connecting_)'):
        if token not in source:
            raise ValueError('missing outbound owner boundary: ' + token)
    if not source.index('!authorized(current_manager)') < source.index('::socket(') < source.index('::connect('):
        raise ValueError('incorrect outbound authorization ordering')
    if source.count('::socket(') != 1 or source.count('::connect(') != 1:
        raise ValueError('unexpected connection creation count')
    for token in ('::listen(', '::accept(', 'getaddrinfo(', 'system('):
        if token in source:
            raise ValueError('unexpected authority: ' + token)
    for path, token in (('src/agent/CMakeLists.txt', 'authorized_transport.cpp'),
                        ('scripts/verify_m12_hardening.py', 'authorized_transport.cpp'),
                        ('tests/enrollment_m44.cpp', 'LIVE6B.2 outbound policy, identity, scope and sticky denial: PASS'),
                        ('docs/README.md', 'LIVE_ENDPOINT_OWNER_LIVE6B2.md')):
        if token not in (ROOT / path).read_text():
            raise ValueError('missing outbound owner registration: ' + path)
    print('LIVE6B.2 outbound owner source contract: PASS (runtime separate; partial candidate)')


if __name__ == '__main__':
    main()
