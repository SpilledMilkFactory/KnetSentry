#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""LIVE6A receipt adapter boundary and regression registration; runtime separate."""
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def require(condition, message):
    if not condition:
        raise ValueError(message)


def main():
    source = (ROOT / 'src/agent/sqlite_receipt_sink.cpp').read_text()
    for token in ('endpoint != endpoint_', 'binding != binding_', 'max_row',
                  'system_clock::now()', 'received <= 0', 'store_.append',
                  'result.id != 0', 'Durability::Durable', 'StoreStatus::Ok',
                  'StoreStatus::ExactRetry', 'catch (...) { return false; }'):
        require(token in source, 'missing receipt guard: ' + token)
    require(source.index('binding != binding_') < source.index('store_.append'), 'binding checked after append')
    for token in ('socket(', 'connect(', 'listen(', 'store_.index(', 'system(', 'std::cout'):
        require(token not in source, 'unexpected receipt adapter authority: ' + token)
    require('sqlite_receipt_sink.cpp' in (ROOT / 'src/agent/CMakeLists.txt').read_text(), 'missing library source')
    require('sqlite_receipt_sink.cpp' in (ROOT / 'scripts/verify_m12_hardening.py').read_text(), 'missing hardening registration')
    test = (ROOT / 'tests/enrollment_m44.cpp').read_text()
    for token in ('ingestion_recovery(fixture); live6_receipt(fixture);', 'SqliteReceiptSink sink',
                  'StorageOpenMode::ExistingV4', 'enroll::revoke', 'store.index(1)',
                  'LIVE6A authenticated durable receipt, lost ACK restart, explicit index and denial: PASS'):
        require(token in test, 'missing receipt regression: ' + token)
    require('LIVE_ENDPOINT_RECEIPT_LIVE6A.md' in (ROOT / 'docs/README.md').read_text(), 'missing documentation')
    print('LIVE6A bounded authenticated receipt bridge: PASS (runtime separate)')


if __name__ == '__main__':
    main()
