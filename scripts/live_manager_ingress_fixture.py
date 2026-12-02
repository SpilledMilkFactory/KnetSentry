#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""Explicit administrator qualification, isolated synthetic TCP/PKI only."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import pwd
import select
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
from contextlib import closing, nullcontext

sys.path.insert(0, str(Path(__file__).resolve().parent))
from live_device_fixture import ENV, require, ip, isolated, configure, await_bytes


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--manager', required=True, type=Path)
    parser.add_argument('--agent', type=Path)
    parser.add_argument('--split-storage', action='store_true')
    parser.add_argument('--volume-handoff', action='store_true')
    parser.add_argument('--desktop', type=Path, help='optional rendered split-store investigation probe')
    parser.add_argument('--operational-probe', type=Path)
    parser.add_argument('--binary', required=True, type=Path)
    args = parser.parse_args()
    manager, binary = args.manager.resolve(strict=True), args.binary.resolve(strict=True)
    agent = args.agent.resolve(strict=True) if args.agent else None
    probe = args.operational_probe.resolve(strict=True) if args.operational_probe else None
    split = args.split_storage
    volume = args.volume_handoff
    require(not volume or not (split or probe or agent or args.desktop), 'volume fixture uses its own configuration')
    desktop = args.desktop.resolve(strict=True) if args.desktop else None
    require(not desktop or split, 'desktop probe requires split mode')
    require(not split or (not probe and not agent), 'split fixture does not compose legacy or production-agent scenarios')
    require(os.geteuid() == 0, 'explicit administrator invocation required')
    uid, gid = int(os.environ['SUDO_UID']), int(os.environ['SUDO_GID'])
    require(uid > 0 and gid > 0 and pwd.getpwuid(uid).pw_gid == gid, 'ordinary sudo caller required')
    os.umask(0o077)
    def invoke(*command):
        return subprocess.run(list(map(str, command)), user=uid, group=gid, extra_groups=[],
                              env=ENV, capture_output=True, timeout=40 if probe or split or volume else 22, check=False)
    authority_context = tempfile.TemporaryDirectory(prefix='ks-ux11-approval-', dir='/run') if split else nullcontext(None)
    with tempfile.TemporaryDirectory(prefix='ks42-', dir='/var/tmp') as name, authority_context as authority_name:
        base = Path(name)
        os.chown(base, uid, gid)
        for folder in ('profile', 'agent', 'registry', 'store', 'ipc', 'audit', 'spool', 'schedule', 'alerts', 'device', 'device-evidence') + (('raw', 'index', 'reopen-audit') if split else ()) + (('raw0', 'raw1', 'index0', 'index1', 'manifest') if volume else ()):
            path = base / folder
            path.mkdir(mode=0o700)
            os.chown(path, uid, gid)
        profile = base / 'profile/ingress.conf'
        profile.write_text(('KSI2' if probe or split or volume else 'KSI1') + ' ksrecv0 192.168.253.10 255.255.255.0 35484 192.168.253.20 '
                           '11000000000000000000000000000000 ' + ('ssh.service' if probe or split or volume else 'fixture.service') + '\n')
        os.chown(profile, uid, gid)
        require(invoke(binary, '--ingress-fixture-seed', base).returncode == 0, 'disposable PKI/storage seed failed')
        if probe:
            binding = '11000000000000000000000000000000' + (base / 'agent/manager.pin').read_bytes().hex()
            require(invoke(probe, '--initialize-operational', base/'store', base/'schedule', base/'alerts', binding).returncode == 0,
                    'operational scheduler seed')
            device = base/'device/device.conf'
            device.write_text('KSD1 allow-unauthenticated-udp 1 ksrecv0 192.168.253.10 255.255.255.0 35483 192.168.253.20\n')
            os.chown(device, uid, gid)
        approval = None
        if split:
            approval = Path(authority_name) / 'storage.approval'
            # The approval directory is root-owned; never execute the manager with root authority.
            os.chown(approval.parent, 0, gid)
            approval.parent.chmod(0o750)
            described = invoke(manager, '--describe-storage-pair', base/'raw', base/'index')
            require(described.returncode == 0 and described.stdout.startswith(b'KSA1\n'), 'split location approval')
            with approval.open('xb') as stream:
                stream.write(described.stdout)
                stream.flush()
                os.fchown(stream.fileno(), 0, gid)
                os.fchmod(stream.fileno(), 0o640)
                os.fsync(stream.fileno())
            require(invoke(manager, '--initialize-approved-storage', approval).returncode == 0, 'split initialization')
            common = ['--approved-storage-file', str(approval), '--ipc-dir', str(base/'ipc'), '--audit-dir', str(base/'audit')]
            require(invoke(manager, *common, '--ingress-profile', base/'profile', '--enrollment-dir', base/'registry').returncode == 2,
                    'split ingress without indexing accepted')
            require(invoke(manager, *common, '--index-pending', 'yes', '--ingress-profile', base/'profile',
                           '--enrollment-dir', base/'raw').returncode != 0, 'overlapping evidence and registry accepted')
            require(invoke(manager, *common, '--event-store-dir', base/'store').returncode != 0, 'mixed legacy mode accepted')
            require(not list((base/'raw').glob('event-*.raw')) and not list((base/'audit').iterdir()),
                    'refused split startup mutated evidence or audit')
        original = os.stat('/proc/self/ns/net')
        os.unshare(os.CLONE_NEWNET)
        current = os.stat('/proc/self/ns/net')
        require((original.st_dev, original.st_ino) != (current.st_dev, current.st_ino), 'namespace unchanged')
        isolated({'lo'})
        ready_r, ready_w = os.pipe()
        go_r, go_w = os.pipe()
        child = os.fork()
        if child == 0:
            os.close(ready_r)
            os.close(go_w)
            try:
                os.unshare(os.CLONE_NEWNET)
                isolated({'lo'})
                os.write(ready_w, b'N')
                await_bytes(go_r, b'C')
                configure('ksrecv1', '192.168.253.20/24')
                ip('address', 'add', '192.168.253.21/24', 'dev', 'ksrecv1')
                isolated({'lo', 'ksrecv1'})
                os.write(ready_w, b'R')
                await_bytes(go_r, b'S')
                if agent is not None:
                    # The production agent must reject veth even with valid PKI and
                    # an otherwise exact profile. Never add a topology test bypass.
                    policy = 'v1;collector=journal;allow-unit=fixture.service;permit=journal-identifiers;permit=buffering'
                    binding = '11000000000000000000000000000000' + (base / 'agent/manager.pin').read_bytes().hex()
                    config = base / 'agent/delivery.conf'
                    config.write_text('KSA1 ksrecv1 192.168.253.20 255.255.255.0 35484 192.168.253.10 '
                                      + binding + ' fixture.service ' + hashlib.sha256(policy.encode()).hexdigest() + '\n')
                    os.chown(config, uid, gid)
                    result = invoke(agent, '--run', '--schema-version', '1', '--collectors', 'journal',
                                    '--unit', 'fixture.service', '--state-dir', base / 'spool', '--buffer-for', binding,
                                    '--delivery-profile', base / 'agent', '--privacy-policy', policy)
                    require(result.returncode == 2 and not result.stdout and
                            result.stderr == b'knetsentry-agent: delivery authorization rejected\n', 'virtual agent attachment not refused')
                    require(not list((base / 'spool').iterdir()), 'denied agent mutated spool')
                    config.unlink()
                # A different numeric source can reach the TCP backlog but must
                # never be passed to the authenticated application receiver.
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as denied:
                    denied.settimeout(5)
                    denied.bind(('192.168.253.21', 0))
                    denied.connect(('192.168.253.10', 35484))
                    try:
                        require(denied.recv(1) == b'', 'unexpected denied peer data')
                    except ConnectionResetError:
                        pass
                os.write(ready_w, b'D')
                await_bytes(go_r, b'A')
                if probe:
                    # The synthetic sender process drops credentials before emitting a
                    # single UDP observation; it never contacts a physical interface.
                    udp = ('import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); '
                           's.bind(("192.168.253.20",0)); s.sendto(b"<134>synthetic-only",("192.168.253.10",35483))')
                    require(invoke('/usr/bin/python3', '-I', '-c', udp).returncode == 0, 'device send')
                result = invoke(binary, '--ingress-fixture-volume' if volume else '--ingress-fixture-classified' if probe or split else '--ingress-fixture-client', base)
                require(result.returncode == 0 and b'LIVE6D.4.2 fixture sender authenticated ACK: PASS' in result.stdout,
                        'approved client failed')
                os.write(ready_w, b'T')
                await_bytes(go_r, b'Q')
                os._exit(0)
            except BaseException:
                os._exit(1)
        os.close(ready_w)
        os.close(go_r)
        proc = None
        try:
            await_bytes(ready_r, b'N')
            ip('link', 'add', 'ksrecv0', 'type', 'veth', 'peer', 'name', 'ksrecv1')
            ip('link', 'set', 'ksrecv1', 'netns', str(child))
            os.write(go_w, b'C')
            await_bytes(ready_r, b'R')
            configure('ksrecv0', '192.168.253.10/24')
            isolated({'lo', 'ksrecv0'})
            extra = ['--operational', 'yes', '--schedule-dir', str(base/'schedule'), '--alert-dir', str(base/'alerts'),
                     '--alert-access', 'read', '--device-profile', str(base/'device'), '--device-evidence-dir', str(base/'device-evidence')] if probe else []
            storage = ['--approved-storage-file', str(approval)] if split else ['--event-store-dir', str(base/'store')]
            if volume:
                storage = ['--storage-raw', str(base/'raw0'), '--storage-index', str(base/'index0'),
                           '--storage-raw-next', str(base/'raw1'), '--storage-index-next', str(base/'index1'),
                           '--storage-volume-state', str(base/'manifest'), '--storage-volume-init', 'yes']
            proc = subprocess.Popen([str(manager), '--ipc-dir', str(base / 'ipc'),
                '--audit-dir', str(base / 'audit'), *storage,
                '--enrollment-dir', str(base / 'registry'), '--index-pending', 'yes',
                '--ingress-profile', str(base / 'profile'), *extra], user=uid, group=gid, extra_groups=[],
                env=ENV, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            data = b''
            end = time.monotonic() + 10
            while b'"event":"manager_ready"' not in data:
                require(time.monotonic() < end and proc.poll() is None and len(data) < 8192, 'manager readiness')
                if select.select([proc.stderr], [], [], 0.2)[0]:
                    data += os.read(proc.stderr.fileno(), 1024)
            def counts():
                if volume:
                    return sum(len(list((base/name).rglob('event-*.raw'))) for name in ('raw0', 'raw1'))
                if split:
                    return len(list((base/'raw').glob('event-*.raw')))
                with closing(sqlite3.connect((base / 'store/events-m64.sqlite3').as_uri() + '?mode=ro', uri=True)) as db:
                    return db.execute('SELECT COUNT(*) FROM events').fetchone()[0]
            os.write(go_w, b'S')
            await_bytes(ready_r, b'D', 10)
            require(counts() == 0, 'denied numeric peer mutated evidence')
            os.write(go_w, b'A')
            # Read actual manager IPC as the ordinary caller. The manager
            # scheduler must publish the newly admitted evidence, not the test.
            request = b'KSIPC/1 EVENTS 0123456789abcdef A - - - 0 0 -\n'
            query_code = ('import socket,sys; s=socket.socket(socket.AF_UNIX); s.settimeout(2); '
                          's.connect(sys.argv[1]); b=bytes.fromhex(sys.argv[2]); '
                          's.sendall(len(b).to_bytes(4,"big")+b); f=s.makefile("rb"); '
                          'n=int.from_bytes(f.read(4),"big"); assert 0<n<=4096; '
                          'sys.stdout.buffer.write(f.read(n))')
            def split_exchange(message):
                result = invoke('/usr/bin/python3', '-I', '-c', query_code, base/'ipc/manager.sock', message.hex())
                require(result.returncode == 0, 'split event IPC exchange')
                return result.stdout.splitlines()

            if volume:
                deadline = time.monotonic() + 12
                while not (base/'handoff-ready').is_file():
                    require(time.monotonic() < deadline and proc.poll() is None, 'first durable sender receipt')
                    time.sleep(0.02)
                require(counts() == 1, 'first receipt before handoff')
                reply = split_exchange(b'KSIPC/1 ROTATE 0123456789abcdef 1 1\n')
                require(reply[0].split()[3:] in ([b'PENDING', b'0', b'0'], [b'OK', b'1', b'1']), 'authenticated primary request')
                deadline = time.monotonic() + 12
                while split_exchange(b'KSIPC/1 VOLUMES 0123456789abcdef\n')[0].split()[3:] != [b'OK', b'1', b'1']:
                    require(time.monotonic() < deadline and proc.poll() is None, 'authenticated handoff completion')
                    time.sleep(0.05)
                require(split_exchange(b'KSIPC/1 VOLUMELOG 0123456789abcdef 0\n')[0].split()[3:] ==
                        [b'OK', b'1', b'1', b'1', b'1', b'1', b'1'], 'durable transition IPC')
                (base/'handoff-go').touch(mode=0o600, exist_ok=False)
            await_bytes(ready_r, b'T', 45 if probe or split or volume else 22)
            expected_count = 2 if probe or split or volume else 1
            require(counts() == expected_count, 'authenticated receipt count')
            if split:
                end = time.monotonic() + 12
                while True:
                    with closing(sqlite3.connect((base/'index/projection.sqlite3').as_uri() + '?mode=ro', uri=True)) as db:
                        rows = db.execute('SELECT id,unit,status_id FROM projection ORDER BY id').fetchall()
                    if rows == [(1, 'ssh.service', 2), (2, 'ssh.service', 2)]:
                        break
                    require(time.monotonic() < end and proc.poll() is None, 'split projection deadline')
                    time.sleep(0.1)
                with closing(sqlite3.connect((base/'store/events-m64.sqlite3').as_uri() + '?mode=ro', uri=True)) as db:
                    require(db.execute('SELECT COUNT(*) FROM events').fetchone()[0] == 0, 'legacy fallback wrote evidence')
                before_query = {p: hashlib.sha256(p.read_bytes()).digest() for d in ('raw', 'index') for p in (base/d).iterdir()}
                page = split_exchange(request)
                require(len(page) == 3 and page[0].split()[3] == b'OK' and page[0].endswith(b' 0'), 'split event page')
                require([row.split()[0] for row in page[1:]] == [b'1', b'2'] and
                        all(row.split()[3:9] == [b'3002', b'1', b'2', b'0', b'1', b'ssh.service'] for row in page[1:]),
                        'split normalized event proof')
                old_session, old_revision = page[0].split()[4:6]
                continuation = b'KSIPC/1 EVENTS 0123456789abcdef A - - - 1 ' + old_revision + b' ' + old_session + b'\n'
                require(split_exchange(continuation)[1:] == page[2:], 'split continuation')
                filtered = request.replace(b' A - - - ', b' D 1 2 ssh.service ')
                require(split_exchange(filtered)[1:] == page[:0:-1], 'split filter and ordering')
                require(len(split_exchange(request.replace(b' - - - ', b' - 1 - '))) == 1, 'split outcome filter')
                bad = invoke('/usr/bin/python3', '-I', '-c', query_code, base/'ipc/manager.sock',
                             request.replace(b' - - - ', b' - - *.service ').hex())
                require(bad.returncode != 0 and not bad.stdout, 'split wildcard accepted')
                # Root is a different peer UID/GID even though it can traverse the private directory.
                denied = subprocess.run(['/usr/bin/python3', '-I', '-c', query_code, str(base/'ipc/manager.sock'), request.hex()],
                                        env=ENV, capture_output=True, timeout=5, check=False)
                require(denied.returncode != 0 and not denied.stdout, 'foreign UID accepted split query')
                require(before_query == {p: hashlib.sha256(p.read_bytes()).digest() for d in ('raw', 'index') for p in (base/d).iterdir()},
                        'split query changed evidence bytes')
            else:
                end = time.monotonic() + 8
                while True:
                    result = invoke('/usr/bin/python3', '-I', '-c', query_code, base / 'ipc/manager.sock', request.hex())
                    lines = result.stdout.splitlines()
                    if result.returncode == 0 and len(lines) == expected_count + 1 and lines[0].split()[3] == b'OK':
                        break
                    require(time.monotonic() < end, 'new receipt not searchable')
                    time.sleep(0.1)
                if volume:
                    require([int(row.split()[0]) for row in lines[1:]] == [1, 129], 'global receipt identity across authenticated handoff')
            if probe:
                def exchange(message):
                    result = invoke('/usr/bin/python3', '-I', '-c', query_code, base/'ipc/manager.sock', message.hex())
                    require(result.returncode == 0, 'operational IPC exchange')
                    return result.stdout
                deadline = time.monotonic() + 12
                while True:
                    reply = exchange(b'KSIPC/1 ALERTS 0123456789abcdef L 0 0 0 0 0 0 -\n').splitlines()
                    if len(reply) == 2 and reply[0].split()[3] == b'OK':
                        require(reply[1].split()[10:] == [b'1', b'2'], 'exact remote alert proof')
                        break
                    require(time.monotonic() < deadline, 'remote detection deadline')
                    time.sleep(0.2)
                ops = exchange(b'KSIPC/1 OPS 0123456789abcdef\n').split()[3:]
                require(len(ops) == 12 and ops[0:2] == [b'1', b'1'] and all(v != b'NA' for v in ops[2:7]) and
                        ops[7:12] == [b'0', b'2', b'128', b'1', b'0'], 'composed freshness and capacity')
                device = exchange(b'KSIPC/1 DEVICE 0123456789abcdef 1\n').split()
                require(len(device) == 15 and device[3] == b'UNAUTHENTICATED_UDP' and device[4] == b'1' and
                        device[-3:-1] == [b'16', b'6'], 'typed unauthenticated device evidence')
                require(b'synthetic-only' not in (base/'device-evidence/device-observations-v1.bin').read_bytes(), 'device message retained')
            profile.unlink()  # explicitly withdraw this disposable profile
            proc.communicate(timeout=8)
            require(proc.returncode == 1 and not (base / 'ipc/manager.sock').exists(), 'withdrawal did not stop manager')
            events = [json.loads(row)['event'] for row in (base / 'audit/service-audit.jsonl').read_text().splitlines()]
            require([e for e in events if e.startswith('ingress_')] ==
                    ['ingress_authorized'] + ['ingress_receipt_authorized', 'ingress_receipt_committed'] * expected_count, 'receipt audit ordering')
            require(events.count('pending_indexed') == expected_count and counts() == expected_count, 'index or evidence duplication')
            if split:
                require(events.count('events_authorized') == 4 and 'authentication_failed' in events, 'split query audit contract')
            if split:
                # A fresh audit session is required by the existing audit contract.
                before = {p: hashlib.sha256(p.read_bytes()).digest() for d in ('raw', 'index') for p in (base/d).iterdir()}
                proc = subprocess.Popen([str(manager), '--approved-storage-file', str(approval),
                    '--ipc-dir', str(base/'ipc'), '--audit-dir', str(base/'reopen-audit')],
                    user=uid, group=gid, extra_groups=[], env=ENV, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
                data = b''
                end = time.monotonic() + 10
                while b'"event":"manager_ready"' not in data:
                    require(time.monotonic() < end and proc.poll() is None and len(data) < 8192, 'split reopen readiness')
                    if select.select([proc.stderr], [], [], 0.2)[0]:
                        data += os.read(proc.stderr.fileno(), 1024)
                # Reopen without enabling indexing or ingress. Old session cursors fail closed.
                require(split_exchange(continuation)[0].split()[3] == b'STALE', 'split old session accepted')
                reopened = split_exchange(request)
                require(reopened[1:] == page[1:] and reopened[0].split()[4] != old_session, 'split reopen query proof')
                if desktop:
                    def event_audit_count():
                        return sum(json.loads(line)['event'] == 'events_authorized'
                                   for line in (base/'reopen-audit/service-audit.jsonl').read_text().splitlines())
                    query_count = event_audit_count()
                    gui_root = base / 'gui-private'
                    gui_root.mkdir(mode=0o700)
                    os.chown(gui_root, uid, gid)
                    gui_env = {**ENV, 'HOME': str(gui_root), 'XDG_CONFIG_HOME': str(gui_root),
                               'XDG_DATA_HOME': str(gui_root), 'XDG_CACHE_HOME': str(gui_root),
                               'XDG_RUNTIME_DIR': str(gui_root), 'QT_QPA_PLATFORM': 'offscreen',
                               'QT_QUICK_BACKEND': 'software', 'QT_QUICK_CONTROLS_STYLE': 'Basic'}
                    rendered = subprocess.run([str(desktop), '--ipc-dir', str(base/'ipc'), '--self-test-timeline', 'events-only'],
                                              user=uid, group=gid, extra_groups=[], env=gui_env,
                                              capture_output=True, timeout=25, check=False)
                    require(rendered.returncode == 0 and b'UX12 rendered event-only investigation and clearing: PASS' in rendered.stdout,
                            'rendered split investigation failed')
                    require(event_audit_count() == query_count + 1, 'rendered split timeline query count')
                    print('UX12 rendered event-only investigation and clearing: PASS')
                proc.send_signal(signal.SIGTERM)
                proc.communicate(timeout=8)
                require(proc.returncode == 0, 'split reopen shutdown')
                require(before == {p: hashlib.sha256(p.read_bytes()).digest() for d in ('raw', 'index') for p in (base/d).iterdir()},
                        'split reopen changed existing evidence')
                if desktop:
                    described = invoke(manager, '--describe-existing-storage-pair', base/'raw', base/'index')
                    require(described.returncode == 0 and described.stdout.startswith(b'KSA2\n'), 'persistent existing approval')
                    lines = described.stdout.decode('ascii').splitlines()
                    require(len(lines) == 8 and len(lines[-1]) == 32, 'persistent approval schema')
                    old_boot = ('00000000-0000-0000-0000-000000000000' if lines[2] != '00000000-0000-0000-0000-000000000000'
                                else 'ffffffff-ffff-ffff-ffff-ffffffffffff')
                    lines[2] = lines[5] = old_boot
                    # A simulated previous boot exercises production rebind without rebooting the host.
                    temporary = approval.with_name('pending')
                    with temporary.open('xb') as stream:
                        stream.write(('\n'.join(lines) + '\n').encode('ascii'))
                        stream.flush()
                        os.fchown(stream.fileno(), 0, gid)
                        os.fchmod(stream.fileno(), 0o640)
                        os.fsync(stream.fileno())
                    temporary.replace(approval)
                    require(invoke(manager, '--initialize-approved-storage', approval).returncode != 0,
                            'persistent approval allowed initialization')
                    approval.unlink()  # Desktop must work without any administrator approval.
                    preferences = gui_root / 'knetsentry-storage'
                    preferences.mkdir(mode=0o700)
                    os.chown(preferences, uid, gid)
                    record = preferences / 'locations.v1'
                    record.write_text(f'KSP1\n{base / "raw"}\n{base / "index"}\n')
                    record.chmod(0o600)
                    os.chown(record, uid, gid)
                    audit_root = base / 'desktop-audit'
                    audit_root.mkdir(mode=0o700)
                    os.chown(audit_root, uid, gid)
                    owned = subprocess.run([str(desktop), '--self-test-owned-storage', str(base)],
                                           user=uid, group=gid, extra_groups=[],
                                           env=gui_env,
                                           capture_output=True, timeout=65, check=False)
                    if owned.returncode != 0:
                        print(f'UX14 owned storage desktop exit: {owned.returncode}', flush=True)
                        # Report only fixed test-stage identifiers, not arbitrary child output.
                        stages = (b'restore-preferences', b'initial-manager-ready', b'navigate-investigations',
                                  b'initial-query', b'navigate-settings', b'clear-field', b'clear-restart',
                                  b'restore-field', b'restore-restart', b'stop-and-clear', b'invalid-path-refusal',
                                  b'final-reopen', b'final-shutdown')
                        for stage in stages:
                            marker = b'UX14 owned storage self-test: FAIL ' + stage
                            if marker in owned.stderr.splitlines():
                                print(marker.decode('ascii'), flush=True)
                    require(owned.returncode == 0 and b'UX14 desktop-owned personal storage, query, stop and invalid path refusal: PASS' in owned.stdout,
                            'desktop-owned persistent storage qualification failed')
                    require(b'UX14 rendered automatic storage apply and clear: PASS' in owned.stdout, 'automatic storage apply failed')
                    sessions = list(audit_root.glob('session-*/service-audit.jsonl'))
                    require(len(sessions) == 3 and all('storage_activated' in p.read_text() for p in sessions),
                            'desktop-owned storage audit sessions missing')
                    require(before == {p: hashlib.sha256(p.read_bytes()).digest() for d in ('raw', 'index') for p in (base/d).iterdir()},
                            'desktop-owned query changed existing evidence')
                    for folder in ('personal-raw', 'personal-index', 'personal-ipc', 'personal-audit'):
                        target = base / folder
                        target.mkdir(mode=0o700)
                        os.chown(target, uid, gid)
                    for folder in ('personal-raw', 'personal-index'):
                        (base / folder).chmod(0o755)
                    proc = subprocess.Popen([str(manager), '--storage-raw', str(base/'personal-raw'),
                        '--storage-index', str(base/'personal-index'), '--ipc-dir', str(base/'personal-ipc'),
                        '--audit-dir', str(base/'personal-audit'), '--index-pending', 'yes'],
                        user=uid, group=gid, extra_groups=[], env=ENV, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
                    data = b''
                    end = time.monotonic() + 10
                    while b'"event":"manager_ready"' not in data:
                        require(time.monotonic() < end and proc.poll() is None and len(data) < 8192, 'personal new pair readiness')
                        if select.select([proc.stderr], [], [], 0.2)[0]:
                            data += os.read(proc.stderr.fileno(), 1024)
                    require((base/'personal-raw/.knetsentry-raw/store.id').is_file() and
                            (base/'personal-index/.knetsentry-index/projection.sqlite3').is_file(), 'personal new pair placement')
                    proc.send_signal(signal.SIGTERM)
                    proc.communicate(timeout=8)
                    require(proc.returncode == 0, 'personal new pair shutdown')
                    print('UX14 isolated personal store initialization without approval: PASS')
                    print('UX14 rendered automatic storage apply and clear: PASS')
                    print('UX14 desktop-owned personal storage, query, stop and invalid path refusal: PASS')
            os.write(go_w, b'Q')
        finally:
            if proc is not None and proc.poll() is None:
                proc.kill()
                proc.communicate(timeout=5)
            os.close(ready_r)
            os.close(go_w)
            try:
                os.kill(child, signal.SIGKILL)
            except ProcessLookupError:
                pass
            os.waitpid(child, 0)
    if agent is not None:
        print('LIVE6D.4.3 actual agent virtual attachment refusal: PASS')
    if split:
        print('UX11 isolated authenticated split receipt, SQLite projection and reopening: PASS')
        print('UX12 isolated split event IPC, authorization, filtering and restart: PASS')
    elif volume:
        print('UX18-E authenticated manager sender across committed handoff: PASS')
    elif probe:
        print('LIVE6D.6 isolated classified receipt, concurrent device evidence, alert and withdrawal: PASS')
    else:
        print('LIVE6D.4.2 isolated manager TCP TLS receipt, searchable evidence and withdrawal: PASS')


if __name__ == '__main__':
    main()
