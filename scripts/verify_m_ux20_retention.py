#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""UX20-A source registration; actual sealed-pair qualification is separate."""
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for path, markers in {
    'include/knetsentry/storage/split_event_store.hpp': ('RetentionAgePolicy', 'GenerationRetentionAssessment', 'assess_retention_age'),
    'tests/split_storage_m610.cpp': ('retention_age_contract();', 'UX20-A sealed generation retention age assessment and refusal: PASS',
        'UX20-A direct sealed generation retention age and substitution refusal: PASS'),
    'docs/README.md': ('UI_REFINEMENT_UX20.md',),
}.items():
    if not all(marker in (ROOT / path).read_text() for marker in markers):
        raise ValueError('UX20-A missing registration: ' + path)
source = (ROOT / 'src/agent/split_event_store.cpp').read_text()
body = source.split('VolumeEventStore::assess_retention_age(', 1)[1].split('VolumeEventStore::raw(', 1)[0]
for marker in ('impl_->verify()', 'impl_->open_bound(entry)', 'owner->impl_->load()', 'owner->impl_->read_index(*raw)',
               'owner->impl_->seal_value(*raw) == entry.seal', 'record.received_ms <= now_ms',
               'now_ms - result.newest_received_ms', 'ages.raw_age_ms != 0', 'ages.index_age_ms != 0',
               'ordinal != impl_->entries.size() - 1', '!impl_->pending_manifest', '!impl_->handoff'):
    if marker not in body:
        raise ValueError('UX20-A missing assessment boundary: ' + marker)
for forbidden in ('unlink', 'publish(', 'commit(', 'recover_locations(', 'load(true)', 'read_index(*raw, true)', 'require_ready()'):
    if forbidden in body:
        raise ValueError('UX20-A assessment must not mutate evidence: ' + forbidden)
if 'policy.retention_ms == 0' not in source:
    raise ValueError('UX20-A production retention must remain disabled')
print('UX20-A sealed generation retention age assessment source contract: PASS (runtime separate)')
