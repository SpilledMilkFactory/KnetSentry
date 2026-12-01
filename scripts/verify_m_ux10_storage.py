#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""UX10 source contract; actual executable and authorization tests remain separate."""
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def main():
    checks = {
        'apps/manager/storage_approval.hpp': ('KSA1', 'O_NOFOLLOW', 'O_NONBLOCK', 'st_uid == 0',
            'st_nlink != 1', 'encode_approval(result) != bytes', 'trusted_approval_directory', 'approval_limit'),
        'apps/manager/main.cpp': ('--describe-storage-pair', '--initialize-approved-storage',
            '--approved-storage-file', 'SplitOpenMode::CreateNew', 'SplitOpenMode::Existing',
            'AuditEvent::StorageActivated', 'load_approval(', 'receipt/index/query integration unavailable'),
        'apps/manager/CMakeLists.txt': ('KnetSentry::SplitStorage',),
        'src/service/audit.cpp': ('storage_activated',),
        'tests/split_storage_m610.cpp': ('UX10 canonical approval and untrusted configuration refusal: PASS',),
        'scripts/check_ux10_storage_activation.py': ('SUDO_UID', 'extra_groups=[]', 'storage_activated', 'UX10 isolated administrator approval, initialization, executable reopening and refusal: PASS'),
        'docs/README.md': ('UI_REFINEMENT_UX10.md',),
    }
    for name, tokens in checks.items():
        body = (ROOT / name).read_text()
        if not all(token in body for token in tokens):
            raise ValueError(f'UX10 contract missing: {name}')
    manager = (ROOT / 'apps/manager/main.cpp').read_text()
    if manager.index('SplitOpenMode::Existing') > manager.index('lifecycle.mark_ready()'):
        raise ValueError('UX10 approval must precede readiness')
    print('UX10 approved split store source contract: PASS (runtime separate)')


if __name__ == '__main__':
    main()
