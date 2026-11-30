#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""Background evidence source boundaries; runtime qualification is separate."""
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def read(path):
    return (ROOT / path).read_text()


def require(condition, label):
    if not condition:
        raise ValueError(label)


def main():
    worker = read('src/agent/live_evidence_worker.cpp')
    header = read('include/knetsentry/storage/live_evidence_worker.hpp')
    model = read('apps/desktop/live_lan_model.cpp')
    for token in ('capacity = 16', 'seconds(6)', 'EvidenceWorker(const EvidenceWorker&) = delete'):
        require(token in header, token)
    for token in ('!approved || !core::live_lan::valid(binding)', 'std::thread(', 'pending_ == capacity',
                  'requests_.clear()', 'results_.clear()', 'Clock::now() - since_ >= deadline',
                  'sample.neighbors.size()', 'outcome == Outcome::Stored ? store.read(store.records())',
                  'if (state_ != State::Ready) { return; }', 'results_.push_back(*record)', 'finished_ = true'):
        require(token in worker, token)
    require('sample.neighbors,' not in worker and '.detach(' not in worker, 'privacy or ownership')
    for token in ('EvidenceStore>', 'append_snapshot(', 'append_passive(', '->read(', '->join('):
        require(token not in model, 'GUI synchronous storage: ' + token)
    for token in ('evidence_->submit_snapshot(*result)', 'evidence_->submit_passive(', 'evidence_->stop()',
                  'evidence_timer_.setInterval(100)', 'turn < Worker::capacity', 'if (update.finished)',
                  'detector_->consume(*update.record)', 'topology_->check_changes()', 'previous writer still closing'):
        require(token in model, 'missing GUI lifecycle: ' + token)
    require('live_evidence_worker.cpp' in read('src/agent/CMakeLists.txt') and
            'live_evidence_worker.cpp' in read('scripts/verify_m12_hardening.py'), 'worker registration')
    require('LIVE6D.1 bounded background evidence, durable ordering and withdrawal: PASS' in
            read('tests/live_evidence_contract.cpp'), 'runtime regression missing')
    require('LIVE_BACKGROUND_EVIDENCE_LIVE6D1.md' in read('docs/README.md'), 'documentation missing')
    print('LIVE6D.1 bounded background evidence source contract: PASS (runtime separate)')


if __name__ == '__main__':
    main()
