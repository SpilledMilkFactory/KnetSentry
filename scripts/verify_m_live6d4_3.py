#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""Source boundary for explicit agent delivery; positive physical LAN is separate."""
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def read(path):
    return (ROOT / path).read_text()


def main():
    owner = read('apps/agent/delivery_profile.cpp')
    agent = read('apps/agent/agent_main.cpp')
    for token in ('O_NOFOLLOW', 'O_NONBLOCK', 'st_nlink != 1', 'same_key', 'current_directory',
                  'read_file(profile.value, "delivery.conf", 512) != policy', 'approved != labels',
                  'approved_unit != unit', 'approved_privacy != privacy', 'core::live_lan::valid(local)',
                  'gate.activate(core::ConfigurationEvidence::Validated, 1, generation',
                  'gate.evaluate(proposal, generation).candidate_in_scope()', 'gate.check_changes()',
                  'queue.owns_state_directory(state.value)', 'queue.count() == 0',
                  'std::make_unique<AuthorizedAgentTransport>', 'transport->step(pin)',
                  'std::chrono::seconds(5)', 'DeliveryState::Complete', 'gate.disable()', '::geteuid() == 0'):
        if token not in owner:
            raise ValueError('missing agent owner boundary: ' + token)
    for forbidden in ('::socket(', '::connect(', '::listen(', '::accept(', 'getaddrinfo(', 'queue.acknowledge('):
        if forbidden in owner:
            raise ValueError('unexpected authority: ' + forbidden)
    if not agent.index('authorize_privacy(') < agent.index('delivery.start(') < agent.index('make_journal_source('):
        raise ValueError('delivery authorization ordering')
    for token in ('--delivery-profile', 'argc != 12', 'delivery.step(*journal)', 'delivery.stop()', '20\'000\'000'):
        if token not in agent:
            raise ValueError('missing executable boundary: ' + token)
    for path, token in (('apps/agent/CMakeLists.txt', 'delivery_profile.cpp'),
                        ('scripts/verify_m12_hardening.py', 'delivery_profile.cpp'),
                        ('scripts/check_m51_agent_runtime.py', 'LIVE6D.4.3 executable delivery configuration refusal: PASS'),
                        ('scripts/live_manager_ingress_fixture.py', 'LIVE6D.4.3 actual agent virtual attachment refusal: PASS'),
                        ('docs/README.md', 'LIVE_AGENT_DELIVERY_LIVE6D4_3.md')):
        if token not in read(path):
            raise ValueError('missing registration: ' + path)
    print('LIVE6D.4.3 explicit agent delivery source contract: PASS (runtime separate)')


if __name__ == '__main__':
    main()
