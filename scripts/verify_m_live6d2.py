#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""LIVE6D.2 source constraints; rotation and recovery require native tests."""
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def read(path):
    return (ROOT / path).read_text()


def require(condition, label):
    if not condition:
        raise ValueError(label)


def main():
    header = read('include/knetsentry/storage/live_evidence.hpp')
    store = read('src/agent/live_evidence.cpp')
    worker = read('src/agent/live_evidence_worker.cpp')
    model = read('apps/desktop/live_lan_model.cpp')
    for token in ('max_records = 8192', 'max_segments = 16', 'max_total_records = max_records * max_segments',
                  'record_bytes = 144', 'std::size_t segments = 1'):
        require(token in header, token)
    for token in ('segments.reserve(segment_count)', 'segment_count > max_segments', 'missing || !file_ok(existing)',
                  'segments.back()->count != segment_limit', 'segment->anchor = previous',
                  'valid_words(decode(record), count + 1)', 'flags | O_CREAT | O_EXCL',
                  'same(opened, named)', 'segment->count * record_bytes', 'count == limit',
                  'segments.at((sequence - 1) / segment_limit)', 'Digest prior = segment.anchor',
                  'segments.back()->count == segment_limit', '::fdatasync(segment->file.value)',
                  '::fsync(directory.value)', 'if (!current()) { failed = true; return Outcome::Unavailable; }'):
        require(token in store, token)
    for token in ('unlink(', 'unlinkat(', 'ftruncate(', 'rename(', 'renameat(', 'remove('):
        require(token not in store, 'unexpected destructive storage operation: ' + token)
    require(store.index('::fdatasync(segment->file.value)') < store.index('segments.push_back') and
            store.index('::fsync(directory.value)') < store.index('segments.push_back'), 'segment creation durability')
    require('EvidenceStore store(directory, binding, true, test_overlay, limit, segments)' in worker and
            'EvidenceStore::max_records, storage::live::EvidenceStore::max_segments' in model and
            'EvidenceStore::max_total_records' in model, 'desktop rotation integration')
    require(read('src/agent/live_detection.cpp').count('EvidenceStore::max_total_records') == 2,
            'global detector sequence bound')
    require('observations-v1-*.bin' in read('.gitignore'), 'private evidence exclusion')
    require('LIVE6D.2 segmented evidence, global sequence, bounded retention and recovery: PASS' in
            read('tests/live_evidence_contract.cpp'), 'native rotation contract missing')
    require('LIVE_EVIDENCE_ROTATION_LIVE6D2.md' in read('docs/README.md'), 'documentation missing')
    print('LIVE6D.2 bounded segmented evidence source contract: PASS (runtime separate)')


if __name__ == '__main__':
    main()
