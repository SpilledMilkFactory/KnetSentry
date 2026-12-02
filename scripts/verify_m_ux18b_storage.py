#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""UX18-B source contract; executable and physical qualification are separate."""
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def main():
    checks = {
        'apps/desktop/daemon_control.cpp': ('configureVolumeStorage', 'volume-anchor', 'O_EXCL | O_NOFOLLOW',
            'if (created) volumeArguments', '--storage-volume-state', '--storage-raw-next', '--storage-index-next',
            'volume_client_.begin_volumes', 'service::VolumeRequest{slot, -1}', 'service::VolumeRequest{-1, slot}',
            'active_raw_ = result->raw', 'active_index_ = result->index', 'Q_EMIT primaryChanged', 'resetVolumes()'),
        'apps/desktop/main.cpp': ('if (live_session || testVolumes)', 'storagePreview.savedPool(true)',
            '&knetsentry::desktop::DaemonControl::requestPrimary', 'UX18-B rendered manager primary switching, history and restart: PASS'),
        'apps/desktop/storage_preview_model.cpp': ('Q_EMIT primaryRequested', 'recordPrimaryNotice', 'volume_notice_timer_'),
        'apps/desktop/StoragePanel.qml': ('panel.storageModel.volumeMode ? qsTr("Primary")', 'panel.storageModel.volumeReady'),
        'src/service/local_ipc.cpp': ('auto raw = current.raw_slot, index = current.index_slot', 'raw_arg != "-"', 'index_arg != "-"'),
        'src/service/health_client.cpp': ('decode_volume_status', 'volume_request_', 'raw >= 128 || index >= 128', 'verify_peer()'),
        'tests/service_health_client_m26.cpp': ('UX18-B bounded volume reply decoder: PASS',),
        'scripts/check_ux18b_desktop_volumes.py': ('--self-test-owned-volumes', 'volume-state/volumes.v1'),
        'docs/README.md': ('UI_REFINEMENT_UX18_B.md',),
    }
    for file, markers in checks.items():
        source = (ROOT / file).read_text()
        for marker in markers:
            if marker not in source:
                raise ValueError(f'UX18-B missing {marker}: {file}')
    print('UX18-B desktop-owned volume and verified primary source contract: PASS (runtime separate)')


if __name__ == '__main__':
    main()
