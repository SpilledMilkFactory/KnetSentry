#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""Disposable direct-driver provisioning and independent evidence reconciliation.

Imported by the existing UX18-H workload. No mounting or execution on import.
"""
import errno
import hashlib
import os
from pathlib import Path
import shutil
import signal
import stat
import subprocess
import tempfile
import time
from contextlib import contextmanager

from check_ux19_native_filesystems import (
    FAT_CONTAINERS, NTFS3, FatOuter, LoopAttachment, Ntfs3gOuter,
    associated_loops, prerequisites, require, run, verify_private_backing,
)

DRIVERS = ('ntfs3g', 'vfat', 'exfat')
MAGIC = {'ntfs3g': 0x65735546, 'vfat': 0x4d44, 'exfat': 0x2011bab0}
ROLES = ('raw0', 'raw1', 'index0', 'index1')
DIRECT_ROLES = ('raw0', 'index1')
MIB = 1024 * 1024


def sha(data):
    return hashlib.sha256(data).hexdigest()


def hex_string(value, length):
    return len(value) == length and all(c in '0123456789abcdef' for c in value)


LIVE_REPLACEMENT_ATTEMPTS = 8
LIVE_REPLACEMENT_NAMES = ('head', 'volumes.v1', 'direct.v1')


class ObservedReplacement(RuntimeError):
    """A pinned, formerly named inode was replaced during live observation."""


def bounded_file(path, cap, *, live_replace=False):
    # Only explicitly selected mutable authority names may be reopened after
    # a proven replacement. Immutable objects and final reconciliation stay strict.
    require(path.is_absolute() and '..' not in path.parts, 'UX19 canonical fixture file path')
    require(not live_replace or path.name in LIVE_REPLACEMENT_NAMES,
            'UX19 live replacement requires a mutable authority name')
    directory = os.open('/', os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for part in path.parts[1:-1]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory)
            os.close(directory); directory = child
        for attempt in range(LIVE_REPLACEMENT_ATTEMPTS if live_replace else 1):
            try:
                return _bounded_file_once(path, cap, live_replace, directory)
            except ObservedReplacement as error:
                if attempt + 1 == LIVE_REPLACEMENT_ATTEMPTS:
                    raise RuntimeError(f'UX19 live authority replacement budget exhausted: {path.name}') from error
                print(f'UX20-E observed live authority replacement: {path.name} attempt={attempt+1}', flush=True)
        raise AssertionError('unreachable bounded read')
    finally:
        os.close(directory)


def _bounded_file_once(path, cap, live_replace, directory):
    def valid_shape(st):
        return (stat.S_ISREG(st.st_mode) and stat.S_IMODE(st.st_mode) == 0o600 and
                0 < st.st_size <= cap)

    def diagnostic(st):
        return (f'{path.name} mode={st.st_mode:o} nlink={st.st_nlink} size={st.st_size} '
                f'cap={cap} dev={st.st_dev} inode={st.st_ino} uid={st.st_uid}')

    def identity(st):
        return st.st_dev, st.st_ino, st.st_uid, st.st_mode, st.st_size, st.st_mtime_ns

    fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=directory)
    try:
        def verify(st):
            require(valid_shape(st), f'UX19 invalid fixture evidence object: {diagnostic(st)}')
            if live_replace and st.st_nlink == 0:
                # A genuine atomic replacement leaves the opened inode
                # unlinked and a different private, single-link successor
                # at the same name in the pinned parent directory. Never
                # accept the old bytes or retry unrelated validation errors.
                try:
                    successor = os.stat(path.name, dir_fd=directory, follow_symlinks=False)
                except OSError as error:
                    raise RuntimeError(f'UX19 authority successor lookup failed: {diagnostic(st)}; errno={error.errno}') from error
                require(valid_shape(successor) and successor.st_nlink == 1 and
                        successor.st_dev == st.st_dev and successor.st_uid == st.st_uid and
                        successor.st_ino != st.st_ino,
                        f'UX19 unverified authority replacement: {diagnostic(st)}; successor {diagnostic(successor)}')
                raise ObservedReplacement(diagnostic(st))
            require(st.st_nlink == 1, f'UX19 invalid fixture evidence object: {diagnostic(st)}')

        before = os.fstat(fd)
        verify(before)
        with os.fdopen(os.dup(fd), 'rb') as stream:
            data = stream.read(cap + 1)
        after = os.fstat(fd)
        require(identity(before) == identity(after) and len(data) == before.st_size,
                f'UX19 fixture object changed during read: {diagnostic(after)}')
        verify(after)
        return data
    finally:
        os.close(fd)


def direct_references(state, media, binding, driver, raw_role, *, complete=False, live=False):
    """Read only the authoritative committed map, never glob immutable objects."""
    require(driver in DRIVERS and binding.startswith('d:') and hex_string(binding[2:], 64),
            'UX19 expected direct catalog binding')
    authority = state/'direct-authorities'/sha(('KNETSENTRY-DIRECT-GENERATION-1\n'+str(media)).encode('ascii'))
    if complete:
        require({p.name for p in authority.iterdir()} == {'direct.v1'}, 'UX19 unresolved direct authority')
    require(not (complete and live), 'UX19 final authority verification must remain strict')
    data = bounded_file(authority/'direct.v1', 64 * 1024, live_replace=live)
    checksum, body = data.split(b'\n', 1)
    require(checksum == sha(body).encode('ascii') and body.endswith(b'\n'), 'UX19 direct authority checksum')
    lines = body.decode('ascii').split('\n')[:-1]
    require(len(lines) >= 8 and lines[0] == ('KNETSENTRY-DIRECT-RAW-V2' if raw_role else 'KNETSENTRY-DIRECT-V1'),
            'UX19 direct authority format')
    revision = int(lines[1]); count = int(lines[7])
    require(0 <= count <= 132 and count <= revision < 2**64 and str(count) == lines[7] and str(revision) == lines[1] and
            len(lines) == 8 + 4*count and
            (lines[2] == '-' if revision == 0 else hex_string(lines[2], 64)) and
            lines[3] == sha(os.fsencode(media)), 'UX19 direct authority shape')
    names = set()

    def reference(fields):
        name, digest, text_size = fields
        size = int(text_size)
        require(name.startswith('ks-object-') and hex_string(name[10:], 32) and name not in names and
                hex_string(digest, 64) and str(size) == text_size and 0 < size <= 8*MIB,
                'UX19 invalid or duplicate direct object reference')
        names.add(name)
        path = media/name
        if complete:
            obj = bounded_file(path, size)
            require(len(obj) == size and sha(obj) == digest, 'UX19 direct object digest')
        return path

    marker = reference(lines[4:7])
    marker_hash = sha(('\n'.join(lines[4:7])+'\n').encode('ascii'))
    expected = 'd:' + sha(f'KNETSENTRY-DIRECT-BINDING-1\n{MAGIC[driver]}\n{media}\n{marker_hash}'.encode('ascii'))
    require(binding == expected, 'UX19 direct generation marker binding')
    if complete:
        marker_data = bounded_file(marker, 128).decode('ascii')
        tag = 'KNETSENTRY-DIRECT-MEDIA-V1\n'
        require(marker_data.startswith(tag) and hex_string(marker_data[len(tag):], 32), 'UX19 media marker content')
    result = {}
    for offset in range(8, len(lines), 4):
        key = lines[offset]
        require(key not in result, 'UX19 duplicate direct logical key')
        result[key] = reference(lines[offset+1:offset+4])
    if raw_role:
        require(2 <= count <= 130 and revision == count and set(result) ==
                {'head', 'store.id'} | {f'event-{i}.raw' for i in range(1, count-1)}, 'UX19 direct raw reference continuity')
    else:
        require(set(result) == {'projection.sqlite3'}, 'UX19 direct index reference shape')
    return result


def reference_selftest():
    """Positive and negative controls for the independent verifier, no mounts."""
    with tempfile.TemporaryDirectory(prefix='ks-ux19-ref-', dir='/var/tmp') as root_name:
        root = Path(root_name); media = root/'media'; media.mkdir(mode=0o700)
        state = root/'state'; authority = state/'direct-authorities'/sha(('KNETSENTRY-DIRECT-GENERATION-1\n'+str(media)).encode())
        authority.mkdir(parents=True, mode=0o700)
        control = authority/'direct.v1'

        def obj(n, content):
            name = f'ks-object-{n:032x}'; path = media/name
            path.write_bytes(content); path.chmod(0o600)
            return f'{name}\n{sha(content)}\n{len(content)}\n'

        marker = obj(1, b'KNETSENTRY-DIRECT-MEDIA-V1\n' + b'1'*32)
        head = obj(2, b'head'); pair = obj(3, b'pair'); raw = obj(4, b'raw')
        obj(5, b'unreferenced interrupted object')
        header = f'KNETSENTRY-DIRECT-RAW-V2\n3\n{"a"*64}\n{sha(os.fsencode(media))}\n{marker}3\n'
        body = header + 'head\n' + head + 'store.id\n' + pair + 'event-1.raw\n' + raw
        binding = 'd:' + sha(f'KNETSENTRY-DIRECT-BINDING-1\n{MAGIC["vfat"]}\n{media}\n{sha(marker.encode())}'.encode())

        def write(text):
            content = text.encode('ascii'); control.write_bytes(sha(content).encode()+b'\n'+content); control.chmod(0o600)

        def verify(pin=binding, driver='vfat'):
            return direct_references(state, media, pin, driver, True, complete=True)

        def refused(action):
            try:
                action()
            except (RuntimeError, OSError, ValueError):
                return
            raise RuntimeError('UX19 verifier accepted invalid reference')

        write(body)
        require(set(verify()) == {'head', 'store.id', 'event-1.raw'}, 'UX19 committed reference inventory')
        refused(lambda: verify('d:'+'0'*64)); refused(lambda: verify(driver='exfat'))
        write(body.replace(raw, head)); refused(verify)
        write(body.replace('event-1.raw', 'event-2.raw')); refused(verify)
        write(body.replace(raw, raw.replace('ks-object-', '../object-'))); refused(verify)
        write(body); p = media/raw.splitlines()[0]; p.write_bytes(b'bad'); refused(verify)
        p.write_bytes(b'raw'); control.write_bytes(b'0'*64+b'\n'+body.encode()); refused(verify)
        write(body); pending = authority/'direct.v1.pending'; pending.touch(); refused(verify); pending.unlink()
        require(set(verify()) == {'head', 'store.id', 'event-1.raw'}, 'UX19 restored references')
        # Index V1 has a single logical projection whose revision may advance.
        index_body = f'KNETSENTRY-DIRECT-V1\n7\n{"a"*64}\n{sha(os.fsencode(media))}\n{marker}1\nprojection.sqlite3\n{raw}'
        write(index_body)
        require(set(direct_references(state, media, binding, 'vfat', False, complete=True)) == {'projection.sqlite3'}, 'UX19 index authority map')
        refused(verify)
        # A leaf or ancestor symlink must never be opened by the privileged verifier.
        link = root/'link'; link.symlink_to(media, target_is_directory=True)
        refused(lambda: bounded_file(link/raw.splitlines()[0], 16))
        p.unlink(); p.symlink_to(media/head.splitlines()[0]); refused(lambda: bounded_file(p, 16))
    print('UX19 direct operational independent authority verifier selftest: PASS', flush=True)


@contextmanager
def mounted_direct_storage(uid, gid, driver):
    """Two real direct filesystems and two distinct ext4 alternates."""
    require(driver in DRIVERS, 'UX19 unsupported fixture driver')
    prerequisites(ntfs3g=driver == 'ntfs3g', fat=driver != 'ntfs3g')
    original = os.stat('/proc/self/ns/mnt'); os.unshare(os.CLONE_NEWNS); current = os.stat('/proc/self/ns/mnt')
    require((original.st_dev, original.st_ino) != (current.st_dev, current.st_ino), 'private mount namespace required')
    run('/usr/bin/mount', '--make-rprivate', '/')
    root = Path(tempfile.mkdtemp(prefix='ks-ux19-live-', dir='/var/tmp'))
    base = root/'fixture'; mounts = {role: root/('mount-'+role) for role in ROLES}
    paths = {role: mount/'store' for role, mount in mounts.items()}
    images = {}; attachments = {}; outer = {}; detached = set(); complete = False

    def mount(role):
        require(not mounts[role].is_mount() and not any(mounts[role].iterdir()), 'UX19 exposed mountpoint modified')
        require(associated_loops(images[role]) == {attachments[role].device}, 'UX19 expected backing association before mount')
        if role in detached:
            # A lazy detach may leave a live filesystem reference briefly.
            # Check exclusive availability of only the verified loop device.
            deadline = time.monotonic() + 30
            while True:
                require(associated_loops(images[role]) == {attachments[role].device}, 'UX19 remount backing association')
                try:
                    fd = os.open(attachments[role].device, os.O_RDONLY | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW)
                except OSError as error:
                    if error.errno != errno.EBUSY or time.monotonic() >= deadline: raise
                    time.sleep(0.2)
                else:
                    os.close(fd); break
        if role in DIRECT_ROLES:
            outer[role].mount(uid, gid)
        else:
            run('/usr/bin/mount', '-i', '-t', 'ext4', '-o', 'rw,nodev,nosuid,noexec', attachments[role].device, str(mounts[role]))
        rows = Path('/proc/self/mountinfo').read_text().splitlines()
        matches = [row.split(' - ', 1)[1].split() for row in rows if ' - ' in row and row.split()[4] == str(mounts[role])]
        kind = ('fuseblk' if driver == 'ntfs3g' else driver) if role in DIRECT_ROLES else 'ext4'
        require(mounts[role].is_mount() and len(matches) == 1 and matches[0][:2] == [kind, attachments[role].device],
                'UX19 direct fixture mount identity')
        st = mounts[role].stat()
        if role in DIRECT_ROLES:
            require(st.st_uid == uid and st.st_gid == gid and stat.S_IMODE(st.st_mode) == 0o700 and
                    not os.statvfs(mounts[role]).f_flag & os.ST_RDONLY, 'UX19 actual private direct mount')
        detached.discard(role)

    def detach(role, *, clean=False):
        require(mounts[role].is_mount(), 'UX19 detach requires actual mounted fixture')
        # Lazy detachment simulates namespace loss while an owner may retain an
        # open descriptor. Never delete backing data before verified teardown.
        run('/usr/bin/umount', *([] if clean else ['-l']), str(mounts[role]))
        detached.add(role)
        require(not mounts[role].is_mount() and not any(mounts[role].iterdir()), 'UX19 detached mountpoint modified')

    @contextmanager
    def pressure(role):
        require(role == 'raw0' and mounts[role].is_mount() and
                paths[role].stat().st_dev == mounts[role].stat().st_dev, 'UX19 direct pressure fixture mount')
        filler = mounts[role]/'pressure.bin'
        fd = os.open(filler, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            written = 0
            while True:
                fs = os.fstatvfs(fd)
                require(0 < fs.f_frsize and fs.f_blocks*fs.f_frsize <= 64*MIB and
                        os.fstat(fd).st_dev == mounts[role].stat().st_dev, 'UX19 direct pressure bound')
                free = fs.f_bavail*fs.f_frsize
                if free <= 256*1024: break
                chunk = min(MIB, free-128*1024)
                require(0 < chunk and written+chunk <= 64*MIB, 'UX19 direct pressure allocation limit')
                try:
                    count = os.write(fd, b'\0'*chunk)
                except OSError as error:
                    if error.errno == errno.ENOSPC: break
                    raise
                require(0 < count <= chunk, 'UX19 pressure write'); written += count
            os.fsync(fd); fs = os.fstatvfs(fd)
            require(fs.f_bavail*fs.f_frsize < MIB, 'UX19 actual direct raw filesystem pressure')
            print('UX19 actual direct raw filesystem pressure below configured reserve: PASS', flush=True)
            yield
        finally:
            os.close(fd); filler.unlink()

    try:
        os.chown(root, 0, gid); root.chmod(0o750)
        base.mkdir(mode=0o700); os.chown(base, uid, gid)
        for role in ROLES:
            image = root/(role+'.img'); images[role] = image
            size = 64 if role == 'raw0' else 256 if role == 'index1' else 32
            with image.open('xb') as stream: stream.truncate(size*MIB)
            formatter = (NTFS3[1] if driver == 'ntfs3g' else FAT_CONTAINERS[driver][1]) if role in DIRECT_ROLES else ('/usr/sbin/mkfs.ext4', '-q', '-F')
            run(*formatter, str(image))
            if role in DIRECT_ROLES and driver == 'vfat':
                with image.open('rb') as stream: bpb = stream.read(512)
                require(len(bpb) == 512 and bpb[17:19] == b'\0\0' and bpb[22:24] == b'\0\0' and
                        bpb[36:40] != b'\0'*4 and bpb[510:512] == b'\x55\xaa', 'UX19 actual FAT32 boot sector')
            device = run('/usr/sbin/losetup', '--find', '--show', str(image), capture_output=True, text=True).stdout.strip()
            attachments[role] = LoopAttachment(image, device)
            verify_private_backing(image, uid, gid)
            mounts[role].mkdir(mode=0o711); mounts[role].chmod(0o711)
            if role in DIRECT_ROLES:
                outer[role] = Ntfs3gOuter(mounts[role], device) if driver == 'ntfs3g' else FatOuter(mounts[role], device, driver)
            mount(role)
            if role not in DIRECT_ROLES: mounts[role].chmod(0o711)
            if role in DIRECT_ROLES:
                run('/usr/bin/mkdir', '-m', '700', str(paths[role]), user=uid, group=gid, extra_groups=[])
            else:
                paths[role].mkdir(mode=0o700); os.chown(paths[role], uid, gid)
            require(paths[role].stat().st_uid == uid and stat.S_IMODE(paths[role].stat().st_mode) == 0o700, 'UX19 private storage owner')
        require(len({path.stat().st_dev for path in paths.values()}) == 4, 'UX19 four distinct fixture filesystems')
        yield base, paths, mount, detach, pressure
        complete = True
    finally:
        try:
            for role in reversed(ROLES):
                if mounts[role].is_mount(): run('/usr/bin/umount', str(mounts[role]))
                require(not mounts[role].is_mount(), 'UX19 fixture mount remains')
            for attachment in attachments.values(): attachment.detach()
            for image in images.values():
                if image.exists(): require(not associated_loops(image), 'UX19 direct backing loop still attached')
            if complete: shutil.rmtree(root)
            else: print(f'UX19 failed direct operational fixture retained: {root}', flush=True)
        except (OSError, RuntimeError, subprocess.SubprocessError) as error:
            raise RuntimeError(f'UX19 direct operational cleanup uncertain; images retained: {root}') from error
    print('UX19 verified direct operational loop detachment and cleanup: PASS', flush=True)


def preview_and_desktop(desktop, manager, seed, base, paths, mount, detach, ordinary, driver):
    """Actual worker and rendered Settings/owned-manager workflow on real drivers."""
    def preview(path):
        return subprocess.run([str(desktop), '--storage-preview-worker', 'validate'], input=os.fsencode(path),
                              **ordinary, capture_output=True, timeout=10)
    for role in DIRECT_ROLES:
        result = preview(paths[role]); require(result.returncode == 0 and result.stdout == b'OK\n', 'UX19 actual direct preview')
        require(not any(paths[role].iterdir()), 'UX19 preview modified destination')
    # A previously valid but now missing unbound path cannot silently fall back.
    # A different valid, unbound private destination would be enrolled on its
    # first verified manager observation; preview is not an identity grant.
    for name in ('negative-control', 'negative-ipc', 'negative-audit', 'negative-index'):
        directory = base/name; directory.mkdir(mode=0o700); os.chown(directory, ordinary['user'], ordinary['group'])
    detach('raw0', clean=True)
    try:
        result = preview(paths['raw0']); require(result.returncode == 1 and not result.stdout, 'UX19 detached preview refusal')
        cmd = [str(manager), '--storage-raw', str(paths['raw0']), '--storage-index', str(base/'negative-index'),
               '--storage-volume-state', str(base/'negative-control'), '--storage-volume-init', 'yes', '--index-pending', 'yes',
               '--ipc-dir', str(base/'negative-ipc'), '--audit-dir', str(base/'negative-audit')]
        result = subprocess.run(cmd, **ordinary, capture_output=True, timeout=15)
        require(result.returncode == 4 and not (base/'negative-control/volumes.v1').exists() and
                not any(paths['raw0'].parent.iterdir()) and not any((base/'negative-index').iterdir()),
                'UX19 invalid unbound preview-to-startup destination refusal')
    finally:
        mount('raw0')
    require(preview(paths['raw0']).returncode == 0, 'UX19 restored actual preview')
    print('UX19 actual direct preview, missing unbound startup refusal and restored preview: PASS', flush=True)

    # The existing rendered test expects a native seeded primary and switches
    # both roles to slot 1. Use real direct spares in separate fixture leaves.
    gui = Path(tempfile.mkdtemp(prefix='ks-ux18b-', dir='/var/tmp'))
    user, group = ordinary['user'], ordinary['group']
    try:
        os.chown(gui, user, group)
        for name in ('gui-private', 'gui-private/knetsentry-storage', 'runtime', 'desktop-audit', 'data', 'cache', 'state'):
            directory = gui/name; directory.mkdir(mode=0o700); os.chown(directory, user, group)
        raw = [paths['raw1'].parent/'gui-raw', paths['raw0'].parent/'gui-raw']
        index = [paths['index0'].parent/'gui-index', paths['index1'].parent/'gui-index']
        for directory in (raw[0], index[0]):
            directory.mkdir(mode=0o700); os.chown(directory, user, group)
        for directory in (raw[1], index[1]):
            run('/usr/bin/mkdir', '-m', '700', str(directory), user=user, group=group, extra_groups=[])
        subprocess.run([str(seed), '--ux18a-seed', str(raw[0]), str(index[0])], **ordinary, check=True, timeout=20)
        record = gui/'gui-private/knetsentry-storage/locations.v1'
        record.write_text(f'KSP2\n2\n{raw[0]}\n{raw[1]}\n2\n{index[0]}\n{index[1]}\n0\n0\n'); record.chmod(0o600); os.chown(record, user, group)
        env = dict(ordinary['env'], HOME=str(gui), QT_QPA_PLATFORM='offscreen', QT_QUICK_CONTROLS_STYLE='Basic',
                   XDG_CONFIG_HOME=str(gui/'gui-private'), XDG_RUNTIME_DIR=str(gui/'runtime'), QT_QUICK_BACKEND='software',
                   XDG_DATA_HOME=str(gui/'data'), XDG_CACHE_HOME=str(gui/'cache'), XDG_STATE_HOME=str(gui/'state'))
        with tempfile.TemporaryFile() as output:
            proc = subprocess.Popen([str(desktop), '--self-test-owned-volumes', str(gui)],
                                    **dict(ordinary, env=env), stdout=output, stderr=output, start_new_session=True)
            try:
                result = proc.wait(timeout=120)
                size = os.fstat(output.fileno()).st_size
                require(size <= 4*MIB, 'UX19 desktop diagnostic bound')
                text = os.pread(output.fileno(), size, 0)
                if result or b'UX18-B rendered manager primary switching, history and restart: PASS' not in text:
                    for line in text.splitlines():
                        if line.startswith(b'UX18-B owned volume self-test: FAIL '): print(line.decode('ascii', errors='replace'))
                    raise RuntimeError('UX19 actual direct desktop qualification failed')
            finally:
                if proc.poll() is None:
                    try: os.killpg(proc.pid, signal.SIGKILL)
                    except ProcessLookupError: pass
                    proc.wait(timeout=5)
        state = gui/'desktop-audit/volume-state'
        # Read committed catalog and tagged authorities, not just GUI status.
        # Import here to avoid a module cycle when this helper is loaded.
        from check_ux18h_concurrent_ingress import catalog_records
        rows = catalog_records(state, {'raw0': raw[0], 'raw1': raw[1], 'index0': index[0], 'index1': index[1]}, driver,
                               direct_roles=('raw1', 'index1'))
        last = rows[-1]
        require(last[2:4] == ['1', '1'], 'UX19 rendered direct primary persistence')
        direct_references(state, Path(last[4]), last[7], driver, True, complete=True)
        direct_references(state, Path(last[5]), last[8], driver, False, complete=True)
        print('UX19 actual direct rendered Settings handoffs, history, restart and committed authorities: PASS', flush=True)
    finally:
        # Only GUI private state, no mountpoints inside this directory.
        shutil.rmtree(gui)
