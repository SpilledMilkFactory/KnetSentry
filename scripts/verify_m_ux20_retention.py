#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""UX20-A/B/C/D/E source registration; actual sealed-pair qualification is separate."""
from pathlib import Path
import subprocess
import sys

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
body = source.split('VolumeEventStore::assess_retention_age(', 1)[1].split('VolumeEventStore::backfill_sealed_receipts(', 1)[0]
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
    raise ValueError('UX20-A single-store retention must remain disabled')
print('UX20-A sealed generation retention age assessment source contract: PASS (runtime separate)')

proof = source.split('VolumeEventStore::inspect_sealed_receipt(', 1)[1].split('VolumeEventStore::prepare_sealed_index(', 1)[0]
for marker in ('impl_->verify()', 'receipt_lookup(*impl_->history, prefix.receipt_root, key)',
               '!leaf.commitment.empty()', 'receipt_commitment(input)', '!impl_->pending_manifest',
               '!impl_->sealed_audit_fault', '!impl_->receipt_fault', '!impl_->handoff'):
    if marker not in proof:
        raise ValueError('UX20-B.1 missing comparison boundary: ' + marker)
for forbidden in ('unlink', 'publish(', 'commit(', 'append(', 'lease(', 'open_bound(', 'Durability::Durable'):
    if forbidden in proof:
        raise ValueError('UX20-B.1 proof must not authorize writes or ACKs: ' + forbidden)
for marker in ('KNETSENTRY-RECEIPT-NODE-1', 'KNETSENTRY-RECEIPT-NODE-2', 'KNETSENTRY-RECEIPT-COMMITMENT-1',
               'leaf.commitment == commitment', 'verified.root == next.at(n).receipt_root'):
    if marker not in source:
        raise ValueError('UX20-B.1 missing encoding/recovery boundary: ' + marker)
for marker in ('UX20-B.1 sealed receipt commitment and read-only comparison: PASS',
               'UX20-B.1 legacy pending and mixed receipt formats: PASS', 'UX20-B.1 direct sealed receipt commitment: PASS'):
    if marker not in (ROOT / 'tests/split_storage_m610.cpp').read_text():
        raise ValueError('UX20-B.1 missing regression marker: ' + marker)
print('UX20-B.1 versioned sealed receipt commitment source contract: PASS (runtime separate)')

backfill = source.split('VolumeEventStore::backfill_sealed_receipts(', 1)[1].split('VolumeEventStore::set_generation_holds(', 1)[0]
for marker in ('!impl_->pending_manifest', '!impl_->receipt_fault', '!impl_->sealed_audit_fault', '!impl_->handoff',
               'impl_->open_bound(entry)', 'impl_->derive_backfill', 'updated.set(ordinal', 'impl_->commit(true)'):
    if marker not in backfill:
        raise ValueError('UX20-B.2 missing backfill boundary: ' + marker)
for marker in ('KNETSENTRY-GENERATION-4', 'original.id == id_value && current.id == id_value',
               'derive_backfill(*owner, *changed, entry, false) == entry.commitment_root',
               'migrated.id == leaf.id'):
    if marker not in source:
        raise ValueError('UX20-B.2 missing commitment authority: ' + marker)
for marker in ('UX20-B.2 verified legacy receipt backfill and interrupted recovery: PASS',
               'UX20-B.2 direct generation commitment backfill: PASS'):
    if marker not in (ROOT / 'tests/split_storage_m610.cpp').read_text():
        raise ValueError('UX20-B.2 missing runtime marker: ' + marker)
print('UX20-B.2 generation-local verified receipt backfill source contract: PASS (runtime separate)')


holds = source.split('VolumeEventStore::set_generation_holds(', 1)[1].split('VolumeEventStore::set_protected_reference(', 1)[0]
for marker in ('impl_->verify()', '!impl_->pending_manifest', '!impl_->receipt_fault', '!impl_->sealed_audit_fault',
               '!impl_->handoff', 'ordinal < impl_->entries.size() - 1', 'entry.holds.revision == expected_revision',
               'impl_->verify_hold_target(ordinal, entry)', 'StoreStatus::Exhausted', 'updated.set(ordinal', 'impl_->commit(true)'):
    if marker not in holds:
        raise ValueError('UX20-B.3.1 missing hold boundary: ' + marker)
for marker in ('KNETSENTRY-GENERATION-5', 'mask <= 3', 'result.holds = entry.holds',
               'proposed.revision != prior.revision + 1', 'expected.holds = proposed',
               'verify_hold_target(*changed, entries.at(*changed))'):
    if marker not in source:
        raise ValueError('UX20-B.3.1 missing hold authority: ' + marker)
for forbidden in ('unlink', 'append(', 'Durability::Durable', 'recover_locations('):
    if forbidden in holds:
        raise ValueError('UX20-B.3.1 hold operation must not reclaim or ACK: ' + forbidden)
for marker in ('UX20-B.3.1 durable role holds, stale release and interrupted recovery: PASS',
               'UX20-B.3.1 direct durable role holds and substitution refusal: PASS',
               'UX20-B.3.1 forged hold transition refusal: PASS'):
    if marker not in (ROOT / 'tests/split_storage_m610.cpp').read_text():
        raise ValueError('UX20-B.3.1 missing runtime marker: ' + marker)
print('UX20-B.3.1 versioned generation role hold source contract: PASS (runtime separate)')

references = source.split('VolumeEventStore::set_protected_reference(', 1)[1].split('VolumeEventStore::set_expiration_authority(', 1)[0]
for marker in ('entry.protection.revision == expected_revision', 'impl_->verify_hold_target(ordinal, entry)',
               'refs.size() < generation_reference_limit', 'impl_->commit(true)', '!impl_->pending_manifest',
               '!impl_->receipt_fault', '!impl_->sealed_audit_fault', '!impl_->handoff'):
    if marker not in references:
        raise ValueError('UX20-B.3.2 missing reference boundary: ' + marker)
for marker in ('KNETSENTRY-GENERATION-6', 'single_reference_change(expected.protection, candidate_entry.protection)',
               'expected.protection = candidate_entry.protection', 'result.raw_protected', 'result.index_protected'):
    if marker not in source:
        raise ValueError('UX20-B.3.2 missing reference authority: ' + marker)
for forbidden in ('unlink', 'append(', 'Durability::Durable', 'recover_locations('):
    if forbidden in references:
        raise ValueError('UX20-B.3.2 reference operation must not reclaim or ACK: ' + forbidden)
print('UX20-B.3.2 bounded protected reference source contract: PASS (runtime separate)')

expiry = source.split('VolumeEventStore::set_expiration_authority(', 1)[1].split('VolumeEventStore::inspect_sealed_receipt(', 1)[0]
for marker in ('entry.expiration.revision == expected_revision', 'entry.holds.revision == expected_hold_revision',
               'entry.protection.revision == expected_reference_revision', 'impl_->verify_expiration_target(ordinal, entry)',
               'impl_->commit(true)', '!impl_->pending_manifest', '!impl_->receipt_fault', '!impl_->sealed_audit_fault', '!impl_->handoff'):
    if marker not in expiry:
        raise ValueError('UX20-B.3 missing expiration boundary: ' + marker)
for marker in ('KNETSENTRY-GENERATION-7', 'ages.revision == a.policy_revision', 'now_ms >= a.assessed_ms',
               '(a.roles & protected_roles(e)) == 0', 'e.protection.references.size() < generation_reference_limit',
               'candidate_entry.expiration.revision != expected.expiration.revision + 1',
               'verify_expiration_target(*changed, next.at(*changed))', 'result.current_expiration_roles = entry.expiration.roles'):
    if marker not in source:
        raise ValueError('UX20-B.3 missing durable decision authority: ' + marker)
for forbidden in ('unlink', 'append(', 'Durability::Durable', 'recover_locations('):
    if forbidden in expiry:
        raise ValueError('UX20-B.3 decision operation must not reclaim or ACK: ' + forbidden)
for marker in ('UX20-B.3 durable expiration authority and stale decision refusal: PASS',
               'UX20-B.3 direct expiration authority and substitution refusal: PASS',
               'UX20-B.3 forged expiration transition refusal: PASS'):
    if marker not in (ROOT / 'tests/split_storage_m610.cpp').read_text():
        raise ValueError('UX20-B.3 missing runtime marker: ' + marker)
print('UX20-B.3 versioned expiration decision source contract: PASS (runtime separate)')

prepare = source.split('VolumeEventStore::prepare_sealed_index(', 1)[1].split('VolumeEventStore::search_sealed_index(', 1)[0]
reader = source.split('VolumeEventStore::search_sealed_index(', 1)[1].split('VolumeEventStore::raw(', 1)[0]
for marker in ('impl_->open_bound(entry)', 'owner->impl_->seal_value(*raw) == entry.seal', 'impl_->verify_backfill',
               'snapshot_bytes', 'prepare_index_snapshot', 'synchronize_index_snapshot', 'impl_->commit(true)'):
    if marker not in prepare:
        raise ValueError('UX20-C missing publication boundary: ' + marker)
for marker in ('impl_->verify()', 'impl_->verified_snapshot', 'snapshot_search', 'global_id',
               '!impl_->pending_manifest', '!impl_->receipt_fault', '!impl_->sealed_audit_fault', '!impl_->handoff'):
    if marker not in reader:
        raise ValueError('UX20-C missing independent read boundary: ' + marker)
for forbidden in ('open_bound(', 'load(', 'publish(', 'commit(', 'unlink', 'Durability::Durable'):
    if forbidden in reader:
        raise ValueError('UX20-C independent reader must not depend on raw or mutate authority: ' + forbidden)
for marker in ('KNETSENTRY-SEALED-INDEX-1', 'KNETSENTRY-GENERATION-8', 'index_snapshot', 'verified_snapshot'):
    if marker not in source:
        raise ValueError('UX20-C missing snapshot authority: ' + marker)
for marker in ('UX20-C independent sealed index and receipt proof, recovery and corruption refusal: PASS',
               'UX20-C direct independent index and restart: PASS'):
    if marker not in (ROOT / 'tests/split_storage_m610.cpp').read_text():
        raise ValueError('UX20-C missing runtime marker: ' + marker)
print('UX20-C independently verified sealed index source contract: PASS (runtime separate)')

reclaim = source.split('VolumeEventStore::reclaim_generation(', 1)[1].split('VolumeEventStore::circular_order(', 1)[0]
for marker in ('expiration_matches', 'derive_reclamation', 'commit(true)', 'finish_reclamation'):
    if marker not in reclaim:
        raise ValueError('UX20-D missing intent boundary: ' + marker)
if reclaim.index('commit(true)') > reclaim.index('finish_reclamation'):
    raise ValueError('UX20-D durable intent must precede reclamation')
for marker in ('KNETSENTRY-GENERATION-9', 'KNETSENTRY-RECLAIM-1', 'verify_retired_receipts', 'physical_inventory', 'RESOLVE_NO_XDEV', 'read_plan', 'execute_plan', 'reclaiming.reset()'):
    if marker not in source:
        raise ValueError('UX20-D missing reclamation boundary: ' + marker)
inventory = source.split('std::vector<DirectObjectReference> physical_inventory(', 1)[1].split('std::string plan_bytes(', 1)[0]
if 'if (descriptor < 0) { throw Failure{StoreStatus::Unavailable}; }\n            auto* stream = fdopendir(descriptor);' not in inventory:
    raise ValueError('UX20-D direct inventory must explicitly reject a failed directory open')
for marker in ('UX20-D native reclamation and restart: PASS', 'UX20-D direct reclamation and restart: PASS',
               'LIVE8 direct reclamation inventory descriptor refusal: PASS'):
    if marker not in (ROOT / 'tests/split_storage_m610.cpp').read_text():
        raise ValueError('UX20-D missing regression marker: ' + marker)
print('UX20-D durable intent and descriptor-relative reclamation source contract: PASS (runtime separate)')

# The retained-index decoder must validate exact wire domains before returning
# typed values, never cast arbitrary integers into an enum and validate later.
enum_decoder = source.split('Enum snapshot_enum(', 1)[1].split('bool snapshot_matches(', 1)[0]
for marker in ('value == static_cast<std::uint64_t>(allowed)', 'return allowed', 'throw Failure{StoreStatus::IntegrityFailure}',
               'C::Base, C::Authentication', 'A::Unknown, A::Logon, A::Logoff',
               'S::Unknown, S::Success, S::Failure', 'M::Classified, M::MetadataOnly, M::AuditTypeUnmapped, M::Redacted, M::Unclassified',
               'G::Unknown, G::IdentityAndAccessManagement', 'V::Unknown, V::Informational, V::Low, V::Medium, V::High, V::Critical, V::Fatal, V::Other',
               'J::Metadata, J::Authentication, J::Audit'):
    if marker not in enum_decoder:
        raise ValueError('UX20-D missing exact enum domain: ' + marker)
if 'static_cast<agent::' in enum_decoder or 'enum_value' in enum_decoder or 'J::Unsupported' in enum_decoder:
    raise ValueError('UX20-D unsafe retained index enum conversion')
if 'UX20-D retained index enum domain refusal: PASS' not in (ROOT / 'tests/split_storage_m610.cpp').read_text():
    raise ValueError('UX20-D missing malformed enum regression')
print('UX20-D exact retained-index enum domain source contract: PASS (runtime separate)')

# The operational scheduler is an explicit policy, not the single-store timer.
maintenance = source.split('VolumeEventStore::maintain_retention(', 1)[1].split('VolumeEventStore::circular_order(', 1)[0]
for marker in ('valid_retention_policy(policy)', 'if (!policy.enabled())', 'loc.verify()', 'fstatvfs(loc.fd()',
               'a.raw_age_elapsed && !a.raw_protected', 'a.index_age_elapsed && !a.index_protected',
               'authorize()', 'backfill_sealed_receipts', 'prepare_sealed_index', 'set_expiration_authority', 'reclaim_generation'):
    if marker not in maintenance:
        raise ValueError('UX20-E missing scheduling boundary: ' + marker)
if not maintenance.index('authorize()') < maintenance.index('set_expiration_authority') < maintenance.index('reclaim_generation'):
    raise ValueError('UX20-E authorization order')
for path, markers in {
    'apps/manager/main.cpp': ('--retention-policy', 'decode_retention_policy'),
    'apps/desktop/storage_locations.hpp': ('KSP3', 'valid_retention_policy'),
    'apps/desktop/StoragePanel.qml': ('retentionEditable', 'confirmRetention.checked', 'saveRetentionPolicy'),
    'src/service/local_ipc.cpp': ('RetentionAuthorized', 'RetentionReclaimed', 'KSIPC/1 PROTECT ', 'RetentionHoldAuthorized', 'authorize_local_peer'),
    'tests/split_storage_m610.cpp': ('UX20-E native scheduled retention and protection: PASS', 'UX20-E direct scheduled retention and protection: PASS', 'UX20-E role-local pressure floor and independent expiry: PASS'),
    'scripts/check_ux18f_storage_recovery.py': ('UX20-E actual manager protected reference, scheduled expiry and historical IPC: PASS',),
}.items():
    if not all(marker in (ROOT / path).read_text() for marker in markers):
        raise ValueError('UX20-E missing registration: ' + path)
print('UX20-E operational policy, protection and scheduling source contract: PASS (runtime separate)')

# Execute the unprivileged control-flow/argv regression before expensive builds
# (the runner also executes this verifier in the normal structural inventory).
# This deliberately does not substitute for the real mounted manager fixture.
subprocess.run([sys.executable, '-I', '-B', str(ROOT / 'scripts/check_ux18f_storage_recovery.py'),
                '--preflight-selftest'], check=True, timeout=15)

for path, markers in {
    'src/agent/split_event_store.cpp': ('if (e.reclamation.pending != 0) { safe = false; return; }',
        'const auto loc = retention_location(e, raw, true);', 'safe = physical_inventory(*loc, e, raw).empty();'),
    'tests/split_storage_m610.cpp': ('sustained_retention_cycles(*owner, raw, indexed)',
        'sustained_retention_cycles(owner, raw, index)', 'sustained_retention_cycles(owner, raw, indexed)',
        'UX20-F four local reuse cycles, allocated evidence reclamation and receipt continuity: PASS',
        '--ux20f-ingress-seed', '--ux20f-ingress-final', 'retention expired retry and conflict'),
    'tests/enrollment_m44.cpp': ('--ux20f-sender1', '--ux20f-sender2', 'retention-half', 'retention-continue'),
    'scripts/check_ux18h_concurrent_ingress.py': ('retention_ingress(base, paths, manager, binary, args.seed',
        'retention_pressure(selected[', '1:0:2:1:0:80', 'actual raw blocks returned',
        'expired physical inventory remains absent', 'retention post-restart ingress and resource envelope',
        'retention audit reconciliation', 'retention-enabled authenticated ingress, expiry, pressure and restart: PASS'),
}.items():
    if not all(marker in (ROOT / path).read_text() for marker in markers):
        raise ValueError('UX20-F missing qualification boundary: ' + path)
print('UX20-F sustained local reuse and retention-enabled authenticated fixture source contract: PASS (runtime separate)')

# Keep the Python listener policy, actual sender destination and ciphertext
# endpoint paired. A fixed distinct port applies only to the separate workload.
fixture = (ROOT / 'scripts/check_ux18h_concurrent_ingress.py').read_text()
sender = (ROOT / 'tests/enrollment_m44.cpp').read_text().split('void ingress_fixture_multi(', 1)[1]
for marker in ('INGRESS_PORT = 35484', 'RETENTION_PORT = 35485',
               "marker('profile/ingress.conf', ingress_profile(INGRESS_PORT))",
               "marker('profile/ingress.conf', ingress_profile(RETENTION_PORT))",
               "listener_bind_probe('192.168.253.10', RETENTION_PORT, 'ksrecv0', ordinary)",
               'retention_listener_selftest()', 'UX20-F independent listener ports and non-reusing TCP bind selftest: PASS'):
    if marker not in fixture:
        raise ValueError('UX20-F missing listener isolation: ' + marker)
for marker in ('fixture_ingress_port = 35484', 'fixture_retention_port = 35485',
               'retention ? fixture_retention_port : fixture_ingress_port',
               'remote.sin_port = htons(port)', '{0xc0a8fd0aU, port}, true)'):
    if marker not in sender:
        raise ValueError('UX20-F sender port mismatch: ' + marker)
print('UX20-F independent fixture listener and restart endpoint source contract: PASS (runtime separate)')

# The actual raw-space measurement requires allocated record data and exact
# seed/sender agreement, not just successful logical deletion of tiny files.
for path, markers in {
    'tests/retention_fixture.hpp': ('cursor.resize(1024', 'retention_row('),
    'tests/enrollment_m44.cpp': ('source.retention_cursor = retention;', 'retention_cursor_contract(f);',
        'UX20-F allocated evidence cursor and canonical sender row: PASS'),
    'tests/split_storage_m610.cpp': ('knetsentry::test_fixture::retention_row(n, conflict)',),
    'scripts/check_ux18h_concurrent_ingress.py': ('retention_allocation_selftest()',
        'before.st_blocks * 512 >= fragment', 'UX20-F actual allocated raw cohort preflight: PASS',
        'first > before', 'second > first', "free_raw('after restart') > before",
        'allocated seed records belong to committed deletion inventory'),
}.items():
    if not all(marker in (ROOT / path).read_text() for marker in markers):
        raise ValueError('UX20-F missing allocated-evidence boundary: ' + path)
print('UX20-F actual allocated raw record and positive capacity source contract: PASS (runtime separate)')
