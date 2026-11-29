#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""LIVE2 structural boundaries; not a substitute for actual packet qualification."""
from pathlib import Path
from verify_m17_suites import CORE_TESTS

ROOT = Path(__file__).resolve().parent.parent


def require(condition, message):
    if not condition:
        raise ValueError(message)


def main():
    helper = (ROOT / 'apps/agent/live_packet_main.cpp').read_text()
    kernel = (ROOT / 'src/agent/live_packet.cpp').read_text()
    model = (ROOT / 'apps/desktop/live_lan_model.cpp').read_text()
    qml = (ROOT / 'apps/desktop/Main.qml').read_text()
    require(helper.index('::socket(AF_PACKET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0)') <
            helper.index('packet::lock_header_filter(fd, selected, true)') < helper.index('::bind(fd') <
            helper.index('!drop_capabilities()') < helper.index('!packet::confine(fd)') <
            helper.index('passive::collect(source, policy'), 'acquisition/filter/confinement ordering')
    for token in ('--approved-session', '::getuid() == 0', 'only_raw_capability()', 'SO_NETNS_COOKIE',
                  'PR_SET_PDEATHSIG, SIGKILL', 'examined < 256', 'topology.check_changes()',
                  'SO_RCVBUF', 'S_ISFIFO', 'O_NONBLOCK'):
        require(token in helper, 'missing helper boundary: ' + token)
    require('packet::format_batch(line, {tcp, udp, icmp, external, examined})' in helper and
            'cursor[-1]' not in helper and 'cursor[-1]' not in kernel, 'bounded forward batch formatting')
    require('!serialization()' in (ROOT / 'tests/live_packet_contract.cpp').read_text(),
            'batch serialization regression missing')
    for token in ('SO_LOCK_FILTER', 'SKF_AD_PROTOCOL', 'SKF_AD_PKTTYPE', 'AUDIT_ARCH_X86_64',
                  'SECCOMP_RET_KILL_PROCESS', 'SYS_recvfrom', 'SYS_write', 'BPF_RET | BPF_K, 20',
                  'BPF_RET | BPF_K, 24'):
        require(token in kernel, 'missing filter or confinement boundary: ' + token)
    for token in ('PACKET_MR_PROMISC', 'SOCK_RAW', 'sendto(', 'sendmsg(', 'system(', 'popen('):
        require(token not in helper, 'unexpected helper capability: ' + token)
    for token in ('/usr/local/libexec/knetsentry-live2-sensor', 'info.ownerId() != 0U', 'info.isSymLink()',
                  'passive_process_.kill()', 'passive_pending_.size() > 1024', 'passive_elapsed_.elapsed() > 6000',
                  'passive_requested_ = passive_requested', 'stopPassive();'):
        require(token in model, 'missing desktop boundary: ' + token)
    # The fixed helper path must be returned on demand, not held in a
    # namespace-scope QString (Clazy non-pod-global-static).
    require('QString sensorPath() {\n    return QStringLiteral("/usr/local/libexec/knetsentry-live2-sensor");\n}' in model and
            'bool trustedSensorPath() {\n    const auto sensor_path = sensorPath();' in model and
            'passive_process_.start(sensorPath(), {' in model and
            model.count('/usr/local/libexec/knetsentry-live2-sensor') == 1 and
            'const QString sensor_path' not in model, 'fixed helper path lifetime and shared use')
    require('passiveConsent.checked' in qml and 'id: passiveConsent' in qml and
            'outside-prefix peers' in qml, 'explicit passive consent missing')
    require('knetsentry_live_packet_contract' in CORE_TESTS, 'native test registration missing')
    require('LIVE_PACKET_ACQUISITION_LIVE2.md' in (ROOT / 'docs/README.md').read_text(), 'documentation missing')
    print('LIVE2 packet acquisition and confinement source contract: PASS (runtime qualification separate)')


if __name__ == '__main__':
    main()
