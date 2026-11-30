#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""LIVE4 source separation and registration; runtime qualification is separate."""
from pathlib import Path
from verify_m17_suites import CORE_TESTS

ROOT = Path(__file__).resolve().parent.parent


def require(condition, label):
    if not condition:
        raise ValueError(label)


def main():
    native = (ROOT / 'src/agent/live_detection.cpp').read_text()
    model = (ROOT / 'apps/desktop/live_lan_model.cpp').read_text()
    qml = (ROOT / 'apps/desktop/Main.qml').read_text()
    for token in ('record.sequence != next_', 'session_ != record.session', 'record.interface_index != index_',
                  'record.local_address != address_', 'record.mask != mask_', 'finding.streak == 3U',
                  'values[3] >= 32U', 'values[3] <= 24U', 'values[4] == 256U', 'values[4] <= 128U',
                  'invalidate()', 'withdraw_passive()'):
        require(token in native, 'missing native review boundary: ' + token)
    for token in ('socket(', 'connect(', 'open(', 'write(', 'system(', 'popen('):
        require(token not in native, 'unexpected detector operation: ' + token)
    worker = (ROOT / 'src/agent/live_evidence_worker.cpp').read_text()
    require(worker.index('outcome == Outcome::Stored') < worker.index('store.read(store.records())') <
            worker.index('results_.push_back(*record)') and
            model.index('if (!update.record)') < model.index('detector_->consume(*update.record)'), 'durable readback ordering')
    require('if (evidence_requested) { startEvidence(); }' in model and
            'detector_.reset();' in model and 'detector_->withdraw_passive();' in model and
            'detector_->reset_connections();' in model, 'consent and withdrawal')
    require(qml.count('window.liveLanModel.detectionSummary') == 2 and
            'Local review findings are not verified incidents' in qml, 'bounded review publication')
    require('knetsentry_live_detection_contract' in CORE_TESTS, 'native contract missing')
    require('LIVE_DETECTION_LIVE4.md' in (ROOT / 'docs/README.md').read_text(), 'documentation missing')
    print('LIVE4 durable readback, bounded local review and withdrawal source contract: PASS (runtime separate)')


if __name__ == '__main__':
    main()
