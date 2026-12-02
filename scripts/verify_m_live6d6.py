#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""Unified operational source contract; physical and runtime tests are separate."""
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent


def main():
    expected = {
        'apps/manager/main.cpp': ('--operational', 'ipc.enable_operational()', 'std::filesystem::equivalent', 'audit.enable_rotation()'),
        'src/service/local_ipc.cpp': ('(!operational_ && index_store_)', 'if (detection_backlog_) return operational_', 'OperationalAuthorized', 'DeviceQueryAuthorized', 'UNAUTHENTICATED_UDP', 'receipt_age_ms()', 'pending(0, std::nullopt, 1)'),
        'apps/agent/delivery_profile.cpp': ('KSA2', 'JournalMode::Authentication', 'valid_auth_unit(unit)', 'approved_privacy != privacy', 'gate.check_changes()'),
        'src/service/manager_ingress.cpp': ('KSI2', 'JournalMode::Authentication', 'valid_auth_unit(p.unit)', 'IngestionPipeline>(configured.endpoint, manager, configured.mode'),
        'src/service/audit.cpp': ('segment_ >= 31', 'O_EXCL', '::fsync(directory_fd_)', 'if (!current())'),
        'src/service/manager_device.cpp': ('observation(std::uint64_t seq)', 'valid_record(record', 'seal(expected, prior)', 'Trust::UnauthenticatedUdp'),
        'src/service/health_client.cpp': ('decode_operational', 'operational_request_', 'std::chrono::seconds(2)'),
        'apps/desktop/Wallboard.qml': ('board.healthModel.operationalStatus',),
        'tests/alert_interface_runtime_m77.py': ('LIVE6D.6 composed pending indexing, detection, operational snapshot and withdrawal: PASS',),
        'scripts/live_manager_ingress_fixture.py': ('LIVE6D.6 isolated classified receipt, concurrent device evidence, alert and withdrawal: PASS',),
        'scripts/live_physical_qualification.py': ('--confirm-disposable-authorized-lan', '--physical-fixture-seed'),
        'docs/README.md': ('LIVE_UNIFIED_OPERATION_LIVE6D6.md',),
    }
    for name, tokens in expected.items():
        body = (ROOT/name).read_text()
        for token in tokens:
            if token not in body:
                raise ValueError(f'{name}: missing {token}')
    print('LIVE6D.6 unified operational source contract: PASS (runtime and physical qualification separate)')


if __name__ == '__main__':
    main()
