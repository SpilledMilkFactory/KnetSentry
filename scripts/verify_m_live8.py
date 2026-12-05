#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""LIVE8 source boundary inventory; runtime qualification remains separate."""
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def require(condition, message):
    if not condition:
        raise ValueError(message)


def main():
    checks = {
        'src/service/manager_network.cpp': ('trusted_helper', 'O_NOFOLLOW', 'SYS_execveat', 'counts->accepted != turn.size()', 'store.append(input_row)', 'store.index(raw.id)', 'NetworkObservationWithdrawn'),
        'src/agent/split_event_store.cpp': ('KNETSENTRY-RAW-LIVE8-V1', 'KNETSENTRY-NETWORK-KEY-1', 'KNETSENTRY-SEALED-INDEX-2', 'network_observation'),
        'src/service/event_query.cpp': ('parse_network_evidence', 'encode_network_evidence', 'decode_hex'),
        'apps/desktop/daemon_control.cpp': ('network_helper_.clear()', '"--lan-sensor"'),
        'scripts/live8_manager_fixture.py': ('os.unshare(os.CLONE_NEWNET)', 'membership() == 0', 'restart changed historical metadata', 'cap_net_raw=ep', 'str(first_audit)', 'str(restart_audit)', 'first audit session modified on restart', 'audit session reused on restart'),
        'tests/split_storage_m610.cpp': ('LIVE8 protection and raw expiry', 'LIVE8 expired receipt proof'),
        'tests/event_explorer_m68.cpp': ('LIVE8 typed IPC projection', 'LIVE8 missing metadata refusal'),
    }
    for name, tokens in checks.items():
        source = (ROOT / name).read_text(encoding='utf-8')
        for token in tokens:
            require(token in source, f'{name}: missing {token}')
    print('LIVE8 typed shared evidence, explicit session and isolated fixture: PASS (source only)')


if __name__ == '__main__':
    main()
