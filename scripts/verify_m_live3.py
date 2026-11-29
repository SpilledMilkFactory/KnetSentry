#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""LIVE3 source contract; actual persistence and GUI tests are separate."""
from pathlib import Path
from verify_m17_suites import CORE_TESTS

ROOT = Path(__file__).resolve().parent.parent


def require(condition, label):
    if not condition:
        raise ValueError(label)


def main():
    store = (ROOT / 'src/agent/live_evidence.cpp').read_text()
    model = (ROOT / 'apps/desktop/live_lan_model.cpp').read_text()
    qml = (ROOT / 'apps/desktop/Main.qml').read_text()
    header = (ROOT / 'include/knetsentry/storage/live_evidence.hpp').read_text()
    for token in ('!approved', 'RESOLVE_NO_SYMLINKS', 'RESOLVE_NO_MAGICLINKS', '0700', '0600', 'st_nlink == 1',
                  'LOCK_EX | LOCK_NB', 'O_EXCL', 'AT_SYMLINK_NOFOLLOW', 'EVP_Q_digest', '::fdatasync', '::fsync',
                  'count == limit', 'getrandom', 'valid_words(decode(record)', 'failed = true', 'same(opened, named)'):
        require(token in store, 'missing evidence boundary: ' + token)
    for token in ('ftruncate(', 'unlink(', 'socket(', 'system(', 'popen(', 'normalize_event('):
        require(token not in store, 'unexpected evidence operation: ' + token)
    require('max_records = 8192' in header and 'record_bytes = 144' in header, 'evidence bounds')
    require('id: evidenceConsent' in qml and 'evidenceConsent.checked' in qml and 'checked: false' in qml,
            'explicit retention consent missing')
    require('if (evidence_requested) { startEvidence(); }' in model and
            'evidence_.reset();' in model and 'append_snapshot(*result)' in model and 'append_passive({values[0]' in model,
            'admission and stop path missing')
    require('knetsentry_live_evidence_contract' in CORE_TESTS, 'native contract not registered')
    require('LIVE_EVIDENCE_ADMISSION_LIVE3.md' in (ROOT / 'docs/README.md').read_text(), 'documentation missing')
    require('observations-v1.bin' in (ROOT / '.gitignore').read_text(), 'private evidence exclusion missing')
    print('LIVE3 typed evidence consent, persistence and separation source contract: PASS (runtime separate)')


if __name__ == '__main__':
    main()
