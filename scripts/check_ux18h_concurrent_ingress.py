#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""Privileged isolated two-peer TCP/TLS workload; all evidence and keys disposable."""
import argparse
import errno
import hashlib
import json
import os
from pathlib import Path
import pwd
import resource
import signal
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time
from contextlib import closing, contextmanager

sys.path.insert(0, str(Path(__file__).resolve().parent))
from live_device_fixture import ENV, require, ip, isolated, configure, await_bytes
from ux19_direct_operational_fixture import (
    DRIVERS, DIRECT_ROLES, bounded_file, direct_references,
    mounted_direct_storage, preview_and_desktop, reference_selftest, sha,
)

TOTAL = 160
ENDPOINTS = ('11' + '0' * 30, '12' + '0' * 30)
REQUEST = 'KSIPC/1 EVENTS 0123456789abcdef A - - - 0 0 -\n'
STATUS = 'KSIPC/1 VOLUMES 0123456789abcdef\n'
QUERY = ('import socket,sys; s=socket.socket(socket.AF_UNIX); s.settimeout(5); '
         's.connect(sys.argv[1]); b=bytes.fromhex(sys.argv[2]); '
         's.sendall(len(b).to_bytes(4,"big")+b); f=s.makefile("rb"); '
         'h=f.read(4); assert len(h)==4; n=int.from_bytes(h,"big"); '
         'assert 0<n<=4096; p=f.read(n); assert len(p)==n; sys.stdout.buffer.write(p)')


def audit_events(base):
    paths = sorted(base.glob('service-audit*.jsonl'))
    # A concurrent append can expose an incomplete final line. It is never
    # treated as a committed receipt. The final stopped-manager proof is strict.
    return [json.loads(line)['event'] for path in paths
            for line in path.read_bytes().splitlines(keepends=True) if line.endswith(b'\n')]


def catalog_records(state, paths=None, driver=None, direct_roles=DIRECT_ROLES):
    """Small fixture catalog; validate committed digests and selected role scope."""
    manifest = bounded_file(state/'volumes.v1', 256 * 1024)
    checksum, body = manifest.split(b'\n', 1)
    require(hashlib.sha256(body).hexdigest().encode() == checksum, 'manifest digest')
    lines = manifest.decode('ascii').splitlines()
    require(lines[1] == 'KNETSENTRY-VOLUMES-V5' and lines[4] == 'B', 'catalog manifest')
    count = int(lines[5])
    require(1 <= count <= 32, 'small workload catalog')

    def obj(digest):
        require(len(digest) == 64 and all(c in '0123456789abcdef' for c in digest), 'object name')
        data = bounded_file(state/'transition-history'/digest, 64 * 1024)
        require(hashlib.sha256(data).hexdigest() == digest, 'catalog object digest')
        return data.decode('ascii').splitlines()

    page = obj(lines[6])
    require(page[:3] == ['KNETSENTRY-GENERATION-CATALOG-1', '0', '0'] and len(page) == count + 3, 'catalog page')
    records = []
    for ordinal, digest in enumerate(page[3:]):
        record = obj(digest)
        require(record[0] in ('KNETSENTRY-GENERATION-1', 'KNETSENTRY-GENERATION-2', 'KNETSENTRY-GENERATION-3') and
                len(record) >= 9 and int(record[1]) == ordinal, 'generation record')
        raw, indexed = Path(record[4]), Path(record[5])
        if paths is None:
            require(raw.is_relative_to(state.parent) and indexed.is_relative_to(state.parent), 'disposable evidence scope')
        else:
            for role, slot, path, binding in (('raw', record[2], raw, record[7]), ('index', record[3], indexed, record[8])):
                require(slot in ('0', '1'), 'fixture slot')
                key = role + slot; parent = paths[key]
                require(path == parent or (path.parent == parent and
                        (path.name.startswith('.knetsentry-generation-') or path.name == '.knetsentry-'+role)), 'selected fixture evidence scope')
                require(not driver or binding.startswith('d:') == (key in direct_roles), 'UX19 direct role binding classification')
        records.append(record)
    return records


def role_references(state, record, raw_role, driver, *, complete=False):
    directory = Path(record[4 if raw_role else 5])
    binding = record[7 if raw_role else 8]
    if driver and binding.startswith('d:'):
        return direct_references(state, directory, binding, driver, raw_role, complete=complete)
    if raw_role:
        if complete or not driver:
            events = {path.name: path for path in directory.glob('event-*.raw')}
        else:
            # A native record can be physically prepared before its head is
            # committed. Count only committed IDs in the direct-mode workload.
            count = int(bounded_file(directory/'head', 80).split(b'\n', 1)[0])
            require(0 <= count <= 128, 'UX19 native committed raw count')
            events = {f'event-{n}.raw': directory/f'event-{n}.raw' for n in range(1, count+1)}
        return events | {'head': directory/'head', 'store.id': directory/'store.id'}
    return {'projection.sqlite3': directory/'projection.sqlite3'}


def projection_rows(path):
    # Read serialized bytes through the bounded no-follow reader. Never open a
    # privileged writable SQLite database or create a journal on evidence media.
    with closing(sqlite3.connect(':memory:')) as db:
        db.deserialize(bounded_file(path, 8 * 1024 * 1024))
        db.execute('PRAGMA trusted_schema=OFF')
        db.execute('PRAGMA query_only=ON')
        return db.execute('SELECT id,unit,status_id FROM projection ORDER BY id').fetchall()


def catalog_rows(base, paths=None, driver=None):
    state = base/'manifest'; evidence = {}; identities = set()
    for ordinal, record in enumerate(catalog_records(state, paths, driver)):
        refs = role_references(state, record, True, driver, complete=True)
        ids = []; digests = {}
        require(bounded_file(refs['store.id'], 32) == record[6].encode('ascii'), 'raw store pairing')
        for key, path in refs.items():
            if key in ('head', 'store.id'): continue
            data = bounded_file(path, 4096)
            checksum, payload = data.split(b'\n', 1)
            require(hashlib.sha256(payload).hexdigest().encode() == checksum, 'raw digest')
            row = data.decode('ascii').splitlines()
            require(len(row) == 9 and row[1] == 'KNETSENTRY-RAW-M610-V1' and row[2] == record[6], 'raw provenance')
            local = int(row[3])
            require(1 <= local <= 128 and key == f'event-{local}.raw' and row[5] == '1' and row[7] == 'ssh.service', 'raw identity')
            cursor = row[8].split('\t')[0]
            identity = (row[6][:32], cursor)
            require(identity not in identities, 'duplicate durable receipt')
            identities.add(identity)
            global_id = ordinal * 128 + local
            require(global_id not in evidence, 'duplicate global ID')
            evidence[global_id] = data; ids.append(local); digests[local] = checksum.decode('ascii')
        require(sorted(ids) == list(range(1, len(ids)+1)), 'contiguous raw identities')
        head_input = 'KNETSENTRY-RAW-HEAD-V1\n' + record[6] + '\n' + ''.join(digests[n] for n in sorted(ids))
        require(bounded_file(refs['head'], 80) == f'{len(ids)}\n{sha(head_input.encode("ascii"))}'.encode('ascii'), 'raw head reconciliation')
        projection = role_references(state, record, False, driver, complete=True)['projection.sqlite3']
        rows = projection_rows(projection)
        require(rows == [(n, 'ssh.service', 2) for n in sorted(ids)], 'raw/index reconciliation')
    require(identities == {(endpoint, f'cursor-{i}') for endpoint in ENDPOINTS for i in range(1, 81)}, 'complete endpoint/cursor reconciliation')
    return evidence


@contextmanager
def mounted_storage(uid, gid):
    """Four private ext4 images; never recurse into a still-mounted directory."""
    original = os.stat('/proc/self/ns/mnt')
    os.unshare(os.CLONE_NEWNS)
    current = os.stat('/proc/self/ns/mnt')
    require((original.st_dev, original.st_ino) != (current.st_dev, current.st_ino), 'private mount namespace required')

    def run(*command, **kwargs):
        return subprocess.run(command, env=ENV, check=True, timeout=30, **kwargs)

    run('/usr/bin/mount', '--make-rprivate', '/')
    root = Path(tempfile.mkdtemp(prefix='ks-ux18h-', dir='/var/tmp'))
    devices = {}
    roles = ('raw0', 'raw1', 'index0', 'index1')
    base = root/'fixture'
    mounts = {role: base/('mount-'+role) for role in roles}
    paths = {role: mount/'store' for role, mount in mounts.items()}

    def mount(role):
        run('/usr/bin/mount', '-t', 'ext4', '-o', 'rw,nodev,nosuid,noexec', devices[role], str(mounts[role]))
        require(mounts[role].is_mount(), 'fixture mount missing')

    def detach(role):
        run('/usr/bin/umount', '-l', str(mounts[role]))
        require(not mounts[role].is_mount(), 'fixture detach failed')

    @contextmanager
    def pressure(role):
        # Pressure only on the verified fixture mount and bounded image, never
        # the host filesystem. Keep filler outside the evidence store.
        require(mounts[role].is_mount() and mounts[role].stat().st_dev == paths[role].stat().st_dev,
                'fixture pressure mount')
        filler = mounts[role]/'pressure.bin'
        fd = os.open(filler, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            offset = 0
            while True:
                fs = os.fstatvfs(fd)
                require(0 < fs.f_frsize and fs.f_blocks * fs.f_frsize <= 32 * 1024 * 1024 and
                        os.fstat(fd).st_dev == mounts[role].stat().st_dev, 'fixture pressure device or size')
                free = fs.f_bavail * fs.f_frsize
                if free <= 256 * 1024: break
                chunk = min(256 * 1024, free - 128 * 1024)
                require(0 < chunk and offset + chunk <= 32 * 1024 * 1024, 'fixture pressure allocation bound')
                try:
                    os.posix_fallocate(fd, offset, chunk)
                except OSError as error:
                    if error.errno == errno.ENOSPC: break
                    raise
                offset += chunk
            os.fsync(fd)
            fs = os.fstatvfs(fd)
            require(fs.f_bavail * fs.f_frsize < 1024 * 1024, 'actual raw filesystem pressure')
            yield
        finally:
            os.close(fd)
            filler.unlink()

    try:
        os.chown(root, 0, gid); root.chmod(0o750)
        base.mkdir(mode=0o700); os.chown(base, uid, gid)
        for role in roles:
            image = root/(role+'.img')
            with image.open('xb') as stream:
                stream.truncate(32 * 1024 * 1024)
            run('/usr/sbin/mkfs.ext4', '-q', '-F', str(image))
            devices[role] = run('/usr/sbin/losetup', '--find', '--show', str(image),
                                capture_output=True, text=True).stdout.strip()
            require(devices[role].startswith('/dev/loop'), 'unexpected loop device')
            mounts[role].mkdir(mode=0o700); mounts[role].chmod(0o711)
            mount(role); mounts[role].chmod(0o711)
            paths[role].mkdir(mode=0o700); os.chown(paths[role], uid, gid)
        require(len({path.stat().st_dev for path in paths.values()}) == 4, 'four distinct fixture filesystems')
        yield base, paths, mount, detach, pressure
    finally:
        errors = []
        for role in reversed(roles):
            try:
                if mounts[role].is_mount(): run('/usr/bin/umount', str(mounts[role]))
            except (OSError, subprocess.SubprocessError) as error:
                errors.append(error)
        for role, device in devices.items():
            try:
                require(not mounts[role].is_mount(), 'fixture mount still present')
                run('/usr/sbin/losetup', '-d', device)
            except (OSError, RuntimeError, subprocess.SubprocessError) as error:
                errors.append(error)
        if errors or any(path.is_mount() for path in mounts.values()):
            raise RuntimeError('fixture mount cleanup failed; disposable images retained')
        shutil.rmtree(root)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--manager', type=Path)
    parser.add_argument('--binary', type=Path)
    parser.add_argument('--direct-filesystem', choices=DRIVERS)
    parser.add_argument('--desktop', type=Path)
    parser.add_argument('--seed', type=Path)
    parser.add_argument('--reference-selftest', action='store_true')
    args = parser.parse_args()
    if args.reference_selftest:
        require(not any((args.manager, args.binary, args.direct_filesystem, args.desktop, args.seed)), 'standalone verifier selftest')
        reference_selftest()
        with tempfile.TemporaryDirectory(prefix='ks-ux19-sqlite-', dir='/var/tmp') as root:
            path = Path(root)/'projection.sqlite3'
            with closing(sqlite3.connect(':memory:')) as db:
                db.execute('CREATE TABLE projection (id INTEGER, unit TEXT, status_id INTEGER)')
                db.execute("INSERT INTO projection VALUES (1, 'ssh.service', 2)")
                path.write_bytes(db.serialize()); path.chmod(0o600)
            require(projection_rows(path) == [(1, 'ssh.service', 2)], 'UX19 serialized projection reader')
            path.write_bytes(b'corrupt projection')
            try:
                projection_rows(path)
            except sqlite3.Error:
                pass
            else:
                raise RuntimeError('UX19 invalid projection accepted')
        print('UX19 bounded read-only serialized projection verifier: PASS', flush=True)
        return
    require(args.manager and args.binary and ((args.direct_filesystem and args.desktop and args.seed) or
            (not args.direct_filesystem and not args.desktop and not args.seed)),
            'manager and sender required; direct mode also requires desktop and split-store seed')
    driver = args.direct_filesystem
    manager, binary = args.manager.resolve(strict=True), args.binary.resolve(strict=True)
    require(os.geteuid() == 0, 'explicit administrator invocation required')
    uid, gid = int(os.environ['SUDO_UID']), int(os.environ['SUDO_GID'])
    require(uid > 0 and gid > 0 and pwd.getpwuid(uid).pw_gid == gid, 'ordinary sudo caller required')
    os.umask(0o077)
    original = os.stat('/proc/self/ns/net')
    os.unshare(os.CLONE_NEWNET)
    now = os.stat('/proc/self/ns/net')
    require((original.st_dev, original.st_ino) != (now.st_dev, now.st_ino), 'namespace unchanged')
    isolated({'lo'})
    ordinary = {'user': uid, 'group': gid, 'extra_groups': [], 'env': ENV, 'umask': 0o077}
    storage = mounted_direct_storage(uid, gid, driver) if driver else mounted_storage(uid, gid)
    with storage as (base, paths, mount, detach, pressure):
        if driver:
            print(f'UX19 actual direct operational driver: {driver}', flush=True)
            preview_and_desktop(args.desktop.resolve(strict=True), manager, args.seed.resolve(strict=True),
                                base, paths, mount, detach, ordinary, driver)
        for name in ('profile', 'registry', 'agent', 'agent2', 'spool', 'spool2', 'conflict-spool', 'store',
                     'manifest', 'ipc', 'audit0', 'audit1'):
            (base/name).mkdir(mode=0o700)
            os.chown(base/name, uid, gid)

        def marker(name, content='ready\n'):
            path = base/name
            with path.open('x') as stream:
                stream.write(content)
                os.fchown(stream.fileno(), uid, gid)
                os.fchmod(stream.fileno(), 0o600)

        marker('profile/ingress.conf', 'KSI3 ksrecv0 192.168.253.10 255.255.255.0 35484 2 '
               f'192.168.253.20 {ENDPOINTS[0]} authentication ssh.service '
               f'192.168.253.22 {ENDPOINTS[1]} authentication ssh.service\n')
        subprocess.run([str(binary), '--ux18h-seed', str(base)], **ordinary, check=True, timeout=20)
        ready_r, ready_w = os.pipe()
        go_r, go_w = os.pipe()
        child = os.fork()
        if child == 0:
            os.close(ready_r); os.close(go_w)
            clients = []
            try:
                os.setsid()
                os.unshare(os.CLONE_NEWNET)
                isolated({'lo'})
                os.write(ready_w, b'N')
                await_bytes(go_r, b'C')
                configure('ksrecv1', '192.168.253.20/24')
                ip('address', 'add', '192.168.253.22/24', 'dev', 'ksrecv1')
                ip('address', 'add', '192.168.253.21/24', 'dev', 'ksrecv1')
                isolated({'lo', 'ksrecv1'})
                os.write(ready_w, b'R')
                await_bytes(go_r, b'S')
                for option in ('--ux18h-sender1', '--ux18h-sender2'):
                    clients.append(subprocess.Popen([str(binary), option, str(base)], **ordinary))
                deadline = time.monotonic() + 440
                for client in clients:
                    require(client.wait(timeout=max(1, deadline-time.monotonic())) == 0, 'sender failed')
                os.write(ready_w, b'T')
                await_bytes(go_r, b'X', 90)
                # A third address has no configured ingress authority.
                import socket
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as denied:
                    denied.settimeout(5)
                    denied.bind(('192.168.253.21', 0))
                    denied.connect(('192.168.253.10', 35484))
                    try:
                        require(denied.recv(1) == b'', 'unconfigured address received TLS data')
                    except ConnectionResetError:
                        pass
                subprocess.run([str(binary), '--ux18h-conflict', str(base)], **ordinary, check=True, timeout=25)
                os.write(ready_w, b'F')
                await_bytes(go_r, b'Q', 90)
            except BaseException as error:
                print(f'UX18-H sender namespace failure: {error}', file=sys.stderr, flush=True)
                for client in clients:
                    if client.poll() is None:
                        client.kill(); client.wait(timeout=5)
                os._exit(1)
            os._exit(0)
        os.close(ready_w); os.close(go_r)
        proc = None
        child_reaped = False
        phase = 'namespace setup'
        started = time.monotonic()
        baseline_fds = baseline_rss = peak_fds = peak_rss = 0
        with tempfile.TemporaryFile() as output:
            try:
                await_bytes(ready_r, b'N')
                ip('link', 'add', 'ksrecv0', 'type', 'veth', 'peer', 'name', 'ksrecv1')
                ip('link', 'set', 'ksrecv1', 'netns', str(child))
                os.write(go_w, b'C'); await_bytes(ready_r, b'R')
                configure('ksrecv0', '192.168.253.10/24')
                isolated({'lo', 'ksrecv0'})
                common = [str(manager), '--storage-raw', str(paths['raw0']), '--storage-raw-next', str(paths['raw1']),
                          '--storage-index', str(paths['index0']), '--storage-index-next', str(paths['index1']),
                          '--storage-volume-state', str(base/'manifest'), '--ipc-dir', str(base/'ipc'),
                          '--index-pending', 'yes', '--ingress-profile', str(base/'profile'), '--enrollment-dir', str(base/'registry')]

                def sample():
                    nonlocal baseline_fds, baseline_rss, peak_fds, peak_rss
                    fd = len(list((Path('/proc')/str(proc.pid)/'fd').iterdir()))
                    rss = next(int(line.split()[1]) for line in (Path('/proc')/str(proc.pid)/'status').read_text().splitlines() if line.startswith('VmRSS:'))
                    if baseline_fds == 0:
                        baseline_fds, baseline_rss = fd, rss
                    peak_fds, peak_rss = max(peak_fds, fd), max(peak_rss, rss)

                def until(test, seconds, label):
                    deadline = time.monotonic() + seconds
                    while not test():
                        require(proc is not None and proc.poll() is None and time.monotonic() < deadline, label)
                        sample()
                        time.sleep(0.05)

                def start(stage):
                    nonlocal proc
                    output.seek(0); output.truncate()
                    old = resource.getrlimit(resource.RLIMIT_NOFILE)
                    require(old[0] == resource.RLIM_INFINITY or old[0] >= 64, 'descriptor prerequisite')
                    resource.setrlimit(resource.RLIMIT_NOFILE, (64, old[1]))
                    try:
                        proc = subprocess.Popen(common + ['--audit-dir', str(base/f'audit{stage}')] +
                                                (['--storage-volume-init', 'yes'] if stage == 0 else []),
                                                **ordinary, stdout=output, stderr=output)
                    finally:
                        resource.setrlimit(resource.RLIMIT_NOFILE, old)
                    until(lambda: b'"event":"manager_ready"' in os.pread(output.fileno(), 65536, 0), 25, 'manager readiness')
                    sample()

                def exchange(command):
                    result = subprocess.run(['/usr/bin/python3', '-I', '-c', QUERY, str(base/'ipc/manager.sock'), command.encode('ascii').hex()],
                                            **ordinary, capture_output=True, timeout=8)
                    require(result.returncode == 0, 'manager IPC')
                    return result.stdout.decode('ascii').splitlines()

                def status():
                    return exchange(STATUS)[0].split()[3:]

                def raw_files():
                    if not driver:
                        return list(paths['raw0'].rglob('event-*.raw')) + list(paths['raw1'].rglob('event-*.raw'))
                    state = base/'manifest'
                    return [path for record in catalog_records(state, paths, driver)
                            for key, path in role_references(state, record, True, driver).items()
                            if key.startswith('event-') and key.endswith('.raw')]

                def raw_count():
                    return len(raw_files())

                def rotate(slots, target):
                    reply = exchange(f'KSIPC/1 ROTATE 0123456789abcdef {slots}\n')[0].split()[3:]
                    require(reply[0] in ('OK', 'PENDING'), 'manual handoff request')
                    until(lambda: status() == ['OK', *target], 25, 'manual handoff completion')

                def stop():
                    proc.send_signal(signal.SIGTERM)
                    require(proc.wait(timeout=15) == 0, 'graceful manager shutdown')

                phase = 'simultaneous trusted sessions'
                start(0); os.write(go_w, b'S')
                until(lambda: all((base/f'trusted{i}').is_file() for i in (1, 2)), 15, 'both TLS sessions must be trusted before sending')
                require(raw_count() == 0, 'premature receipt')
                sample()
                marker('send-first')
                phase = 'lost application ACK and restart'
                until(lambda: audit_events(base/'audit0').count('ingress_receipt_committed') == 2, 12, 'first two durable commitments')
                require(raw_count() == 2, 'first two receipts')
                initial = {p: p.read_bytes() for p in raw_files()}
                marker('discard-first')
                until(lambda: all((base/f'closed{i}').is_file() for i in (1, 2)), 10, 'discarded ACK sessions closed')
                # Let the manager observe both EOFs before restarting the listener.
                time.sleep(1.1)
                if driver:
                    # A real abrupt loss of the known fixture manager after both
                    # commits, before either sender can consume its ACK. Remove
                    # only its verified stale fixture IPC socket after reaping.
                    socket_path = base/'ipc/manager.sock'; original_socket = socket_path.lstat()
                    require(stat.S_ISSOCK(original_socket.st_mode) and original_socket.st_uid == uid, 'UX19 fixture IPC socket identity')
                    proc.kill(); require(proc.wait(timeout=10) == -signal.SIGKILL, 'UX19 abrupt manager stop')
                    stale = socket_path.lstat()
                    require(stat.S_ISSOCK(stale.st_mode) and stale.st_uid == uid and
                            (stale.st_dev, stale.st_ino) == (original_socket.st_dev, original_socket.st_ino), 'UX19 stale socket identity')
                    socket_path.unlink()
                else:
                    stop()
                start(1); marker('resume-senders')
                if driver: print('UX19 actual manager SIGKILL and committed lost ACK recovery: PASS', flush=True)
                phase = 'manual independent handoffs during delivery'
                until(lambda: raw_count() >= 4, 30, 'continued ingress after restart')
                require(raw_count() < TOTAL and not any((base/f'complete{i}').exists() for i in (1, 2)), 'handoff overlap prerequisite')
                rotate('1 -', ['1', '0'])
                until(lambda: raw_count() >= 8, 30, 'continued raw handoff ingress')
                require(raw_count() < TOTAL and not any((base/f'complete{i}').exists() for i in (1, 2)), 'indexed handoff overlap prerequisite')
                rotate('- 1', ['1', '1'])
                at_index_switch = raw_count()
                phase = 'distant raw unavailability during delivery'
                detach('raw0')
                substitute = None; original_substitute = None
                try:
                    if driver:
                        # Offer a private, writable native directory at the
                        # previously bound direct path. It must not be adopted.
                        substitute = paths['raw0']; substitute.mkdir(mode=0o700); os.chown(substitute, uid, gid)
                        original_substitute = substitute.lstat()
                    until(lambda: status()[0] == 'DEGRADED', 15, 'degraded history detected')
                    require(exchange(REQUEST)[0].split()[3] == 'UNAVAILABLE', 'complete history refuses missing raw')
                    committed = audit_events(base/'audit1').count('ingress_receipt_committed')
                    time.sleep(3)
                    require(audit_events(base/'audit1').count('ingress_receipt_committed') == committed, 'ACK authority blocked during missing history')
                finally:
                    if original_substitute is not None:
                        observed = substitute.lstat()
                        require(stat.S_ISDIR(observed.st_mode) and observed.st_uid == uid and
                                (observed.st_dev, observed.st_ino) == (original_substitute.st_dev, original_substitute.st_ino) and
                                not any(substitute.iterdir()), 'UX19 no writes to substituted direct parent')
                        substitute.rmdir()
                    mount('raw0')
                until(lambda: status() == ['OK', '1', '1'], 25, 'original media recovery')
                if driver: print('UX19 actual bound direct media substitution refusal and recovery: PASS', flush=True)
                phase = 'active indexed mount loss and raw-derived reconstruction'
                until(lambda: raw_count() >= at_index_switch + 1,
                      25, 'active evidence before indexed loss')
                existing = {p: p.read_bytes() for p in raw_files()}
                require(raw_count() <= 20, 'early handoff workload bound')
                direct_projection_original = []
                if driver:
                    # Prove the active direct index actually contains a real
                    # authenticated receipt before removing that mount.
                    def direct_projection_present():
                        state = base/'manifest'
                        try:
                            current = catalog_records(state, paths, driver)[-1]
                            require(current[3] == '1' and current[8].startswith('d:'), 'UX19 active direct index binding')
                            projection = role_references(state, current, False, driver, complete=True)['projection.sqlite3']
                            rows = projection_rows(projection)
                            if not rows: return False
                            require(all(1 <= n <= 128 and unit == 'ssh.service' and status_id == 2 for n, unit, status_id in rows),
                                    'UX19 direct indexed evidence identity')
                            direct_projection_original[:] = [(projection, sha(bounded_file(projection, 8*1024*1024)))]
                            return True
                        except (RuntimeError, OSError, sqlite3.Error):
                            return False
                    until(direct_projection_present, 25, 'UX19 authenticated direct index projection before loss')
                    print('UX19 authenticated direct index projection before mount loss: PASS', flush=True)
                detach('index1')
                until(lambda: status() == ['OK', '1', '0'], 25, 'automatic indexed reconstruction')
                require(all(p.read_bytes() == data for p, data in existing.items()), 'indexed reconstruction changed raw evidence')
                mount('index1')
                if driver:
                    require(len(direct_projection_original) == 1 and all(sha(bounded_file(path, 8*1024*1024)) == digest
                            for path, digest in direct_projection_original), 'UX19 original direct projection preserved after reconstruction')
                marker('continue-load')
                phase = 'sustained ingress and automatic quota rollover'
                until(lambda: status() == ['OK', '0', '0'], 400, 'automatic raw quota rollover preserves index role')
                require(raw_count() < TOTAL and not all((base/f'complete{i}').exists() for i in (1, 2)), 'raw capacity overlap prerequisite')
                phase = 'actual raw filesystem capacity pressure during delivery'
                with pressure('raw0'):
                    until(lambda: status() == ['OK', '1', '0'], 30, 'automatic distinct raw capacity rollover')
                phase = 'complete durable delivery and projection drain'
                until(lambda: all((base/f'complete{i}').is_file() for i in (1, 2)), 400, 'both durable outboxes drain')
                await_bytes(ready_r, b'T', 10)
                require(raw_count() == TOTAL, 'all durable receipts present exactly once')
                require(all(p.read_bytes() == data for p, data in initial.items()), 'lost ACK retry changed original bytes')

                def fully_indexed():
                    try:
                        return len(catalog_rows(base, paths if driver else None, driver)) == TOTAL
                    except (RuntimeError, OSError, sqlite3.Error):
                        return False

                until(fully_indexed, 45, 'complete projection drain')
                transitions = (['1', '0'], ['1', '1'], ['1', '0'], ['0', '0'], ['1', '0'])
                for cursor, expected in enumerate(transitions):
                    fields = exchange(f'KSIPC/1 VOLUMELOG 0123456789abcdef {cursor}\n')[0].split()[3:]
                    require(fields == ['OK', '1', '0', '5', str(cursor+1), *expected], 'ordered manual and automatic transitions')
                phase = 'authenticated conflicting retry'
                before = audit_events(base/'audit1')
                os.write(go_w, b'X'); await_bytes(ready_r, b'F', 40)
                after = audit_events(base/'audit1')
                require(after.count('ingress_receipt_authorized') == before.count('ingress_receipt_authorized') + 1 and
                        after.count('ingress_receipt_committed') == before.count('ingress_receipt_committed') and raw_count() == TOTAL,
                        'conflicting receipt reached sink but was not committed')
                phase = 'historical IPC pagination and evidence reconciliation'
                ids = []
                command = REQUEST
                for _ in range(21):
                    page = exchange(command)
                    header = page[0].split()
                    require(header[3] == 'OK', 'complete history page')
                    ids.extend(int(row.split()[0]) for row in page[1:])
                    if header[6] == '0': break
                    require(len(page) == 9, 'bounded page size')
                    command = f'KSIPC/1 EVENTS 0123456789abcdef A - - - {ids[-1]} {header[5]} {header[4]}\n'
                require(len(ids) == TOTAL and ids == sorted(set(ids)), 'ordered unique global IDs')
                sample()
                require(peak_fds <= 64 and peak_rss <= baseline_rss + 65536, 'sampled process resource envelope')
                # Explicit profile withdrawal must end the listener and manager.
                (base/'profile/ingress.conf').unlink()
                require(proc.wait(timeout=12) == 1 and not (base/'ipc/manager.sock').exists(), 'profile withdrawal')
                evidence = catalog_rows(base, paths if driver else None, driver)
                require(ids == sorted(evidence), 'manager page/raw/index ID reconciliation')
                events = audit_events(base/'audit0') + audit_events(base/'audit1')
                require(events.count('ingress_receipt_committed') >= TOTAL + 2 and 0 < events.count('pending_indexed') <= TOTAL and
                        events.count('storage_rotated') == 5 and 'storage_unavailable' in events and 'storage_recovered' in events,
                        'durable receipt/index/transition/recovery audit reconciliation')
                os.write(go_w, b'Q')
                _, child_status = os.waitpid(child, 0)
                child_reaped = True
                require(os.WIFEXITED(child_status) and os.WEXITSTATUS(child_status) == 0, 'sender namespace shutdown')
                print(f'UX18-H delivered {TOTAL} unique records; elapsed {time.monotonic()-started:.3f}s; '
                      f'FD baseline/peak {baseline_fds}/{peak_fds}; RSS KiB baseline/peak {baseline_rss}/{peak_rss}', flush=True)
                print('UX18-H simultaneous authenticated senders, lost ACK restart, manual and automatic handoffs, degraded recovery and exact evidence reconciliation: PASS')
                if driver:
                    print(f'UX19 actual {driver} direct authenticated manager, capacity rollover and exact reconciliation: PASS', flush=True)
            except BaseException:
                size = os.fstat(output.fileno()).st_size
                tail = os.pread(output.fileno(), min(size, 4096), max(0, size-4096))
                print(f'UX18-H failed phase: {phase}; manager exit: {proc.poll() if proc else None}', file=sys.stderr)
                print(tail.decode('utf-8', errors='replace'), file=sys.stderr)
                raise
            finally:
                if proc is not None and proc.poll() is None:
                    proc.kill(); proc.wait(timeout=5)
                os.close(ready_r); os.close(go_w)
                if not child_reaped:
                    try:
                        os.killpg(child, signal.SIGKILL)
                    except ProcessLookupError:
                        try: os.kill(child, signal.SIGKILL)
                        except ProcessLookupError: pass
                    os.waitpid(child, 0)

    if driver:
        print(f'UX19 actual {driver} direct operational closure candidate: PASS', flush=True)


if __name__ == '__main__':
    main()
