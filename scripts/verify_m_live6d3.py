#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""Local review journal source boundaries; native and GUI tests are separate."""
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def read(path):
    return (ROOT / path).read_text()


def require(condition, label):
    if not condition:
        raise ValueError(label)


def main():
    store = read('src/agent/live_evidence.cpp')
    header = read('include/knetsentry/storage/live_evidence.hpp')
    worker = read('src/agent/live_evidence_worker.cpp')
    model = read('apps/desktop/live_lan_model.cpp')
    qml = read('apps/desktop/Main.qml')
    for token in ('max_review_transitions = 512', 'max_review_span = 256', 'ReviewAction', 'expected_revision'):
        require(token in header, token)
    for token in ('local-reviews-v1.bin', 'command.expected_revision != previous_review->revision',
                  'last->session != session', 'sequence <= command.activation', '++matches == 3U',
                  'review_words(*entry, i + 1U) != words', 'review_current()', 'readback != record',
                  '::fdatasync(review_file.value)', '::fsync(directory.value)', 'review_failed = true'):
        require(token in store, token)
    require('return {2, ordinal' in store and 'approved ? impl_->record_review(command)' in store, 'domain or consent')
    require('store.review_history(true)' in worker and 'store.record_review(*command, true)' in worker and
            'results_.push_back(*review)' in worker, 'background journal ownership')
    require(model.index('detector_->consume(*update.record)') < model.index('if (!was_active && now_active)') and
            'ReviewAction::Recover' in model and 'ReviewAction::Acknowledge' in model and
            'slot.activation == update.review->activation' in model and 'slot.acknowledging' in model,
            'desktop lifecycle')
    require('acknowledgeReview(false)' in qml and 'acknowledgeReview(true)' in qml and
            'local-reviews-v1.bin' in read('.gitignore'), 'operator controls or private file exclusion')
    require('LIVE6D.3 local review journal, durable acknowledgement and recovery: PASS' in
            read('tests/live_evidence_contract.cpp'), 'native test marker missing')
    require('LIVE_REVIEW_JOURNAL_LIVE6D3.md' in read('docs/README.md'), 'documentation missing')
    print('LIVE6D.3 durable local review journal source contract: PASS (runtime separate)')


if __name__ == '__main__':
    main()
