#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""UX19.3-B scoped NFSv4 authority qualification on a disposable Ganesha export.
No host exports/services are changed. Requires explicitly installed fixture tools.
Not a production writer, live-partition fencing, or NFSv3 qualification.
"""
import argparse
import os
from pathlib import Path
import pwd
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from check_ux19_native_filesystems import LoopAttachment, associated_loops, verify_private_backing
from ux19_direct_operational_fixture import bounded_file, hex_string, sha

ENV = {'PATH': '/usr/sbin:/usr/bin', 'LC_ALL': 'C'}
TOOLS = ('ip', 'unshare', 'nsenter', 'setpriv', 'sleep', 'hostname', 'mount', 'umount', 'mount.nfs',
         'losetup', 'mkfs.ext4', 'rpcbind', 'ganesha.nfsd')
VERSIONS = ('4.1', '4.2')


def require(value, message):
    if not value:
        raise RuntimeError(message)


def prerequisites():
    paths = {name: shutil.which(name, path=ENV['PATH']) for name in TOOLS}
    require(all(paths.values()), 'missing NFS fixture tools: ' + ', '.join(k for k, v in paths.items() if not v) +
            '; explicitly install nfs-common nfs-ganesha nfs-ganesha-vfs rpcbind iproute2 util-linux e2fsprogs')
    print('UX19.3 NFSv4 isolated Ganesha fixture tools: PASS', flush=True)
    return paths


def ns_identity(pid, kind):
    st = os.stat(f'/proc/{pid}/ns/{kind}')
    return st.st_dev, st.st_ino


def mount_rows(path):
    # Do not stat a possibly unreachable remote path during cleanup.
    with open('/proc/self/mountinfo', 'rb') as stream:
        rows = stream.read(1024 * 1024 + 1)
    require(len(rows) <= 1024 * 1024 and rows.endswith(b'\n'), 'mount inventory bound')
    return [line for line in rows.splitlines() if line.split(b' ')[4] == os.fsencode(path)]


def mounted(path):
    return bool(mount_rows(path))


def config_text(export, recovery, version):
    require(version in VERSIONS and all(str(p).startswith('/var/tmp/ks-ux19-nfs-') and
            all(c.isascii() and (c.isalnum() or c in '/-_') for c in str(p))
            for p in (export, recovery)), 'fixture config path')
    return f'''NFS_CORE_PARAM {{
    Protocols = 4;
    NFS_Port = 2049;
    Bind_addr = 0.0.0.0;
    Enable_NLM = false;
    Enable_RQUOTA = false;
    Enable_UDP = false;
    Clustered = false;
}}
NFS_KRB5 {{ Active_krb5 = false; }}
NFSv4 {{
    Minor_Versions = {version[-1]};
    Lease_Lifetime = 10;
    Grace_Period = 10;
    RecoveryBackend = fs;
    RecoveryRoot = "{recovery}";
    Only_Numeric_Owners = true;
    Delegations = false;
}}
EXPORT {{
    Export_Id = 1;
    Path = "{export}";
    Pseudo = /evidence;
    Access_Type = None;
    Protocols = 4;
    Transports = TCP;
    SecType = sys;
    Squash = Root_Squash;
    Anonymous_uid = 65534;
    Anonymous_gid = 65534;
    NFS_Commit = true;
    CLIENT {{ Clients = 10.231.41.2, 10.231.42.2; Access_Type = RW; }}
    FSAL {{ Name = VFS; }}
}}
'''


def reconcile(state, media, selected_path, token, uid, *, report=True):
    # Server-side verification after all clients are unmounted and the daemon
    # stopped. Only native committed references are authoritative.
    require({p.name for p in state.iterdir()} == {'direct.v1'}, 'unresolved native authority')
    data = bounded_file(state/'direct.v1', 64*1024)
    checksum, body = data.split(b'\n', 1)
    require(checksum == sha(body).encode() and body.endswith(b'\n'), 'native authority checksum')
    lines = body.decode('ascii').splitlines()
    require(len(lines) == 24 and lines[:2] == ['KNETSENTRY-DIRECT-RAW-V2', '4'] and
            hex_string(lines[2], 64) and lines[3] == sha(os.fsencode(selected_path)) and lines[7] == '4',
            'native authority canonical shape')
    require(bounded_file(media/'ks-owner-v1', 64) == token.encode() and
            (media/'ks-owner-v1').stat().st_uid == uid, 'server ownership claim continuity')
    names = set()
    def reference(fields):
        name, digest, length = fields
        size = int(length)
        require(name.startswith('ks-object-') and hex_string(name[10:], 32) and name not in names and
                hex_string(digest, 64) and str(size) == length and 0 < size <= 8*1024*1024, 'invalid reference')
        names.add(name)
        obj = media/name
        content = bounded_file(obj, size)
        require(obj.stat().st_uid == uid and len(content) == size and sha(content) == digest, 'server evidence mismatch')
        return content
    marker = reference(lines[4:7])
    tag = b'KNETSENTRY-DIRECT-MEDIA-V1\n'
    require(marker.startswith(tag) and hex_string(marker[len(tag):].decode('ascii'), 32), 'media marker continuity')
    expected = {'event-1.raw': b'synthetic raw record', 'event-2.raw': b'second synthetic raw record',
                'head': b'second head', 'store.id': b'synthetic store identity'}
    actual = {}
    for offset in range(8, len(lines), 4):
        key = lines[offset]
        require(key not in actual, 'duplicate authority key')
        actual[key] = reference(lines[offset+1:offset+4])
    require(actual == expected, 'server committed raw/head evidence mismatch')
    if report:
        print('UX19.3 independent server-side committed object reconciliation: PASS', flush=True)


class Fixture:
    def __init__(self, tools, version, uid, gid):
        self.tools, self.version, self.uid, self.gid = tools, version, uid, gid
        self.root = Path(tempfile.mkdtemp(prefix='ks-ux19-nfs-', dir='/var/tmp'))
        os.chown(self.root, 0, gid)
        self.root.chmod(0o750)
        self.backing = self.root/'server.img'
        self.control_backing = self.root/'control.img'
        self.server_mount = self.root/'server'
        self.control_mount = self.root/'control'
        self.export = self.server_mount/'export'
        self.state = self.control_mount/'native-authority'
        self.recovery = self.root/'recovery'
        self.mounts = [self.root/'client-a', self.root/'client-b']
        self.clients = []
        self.server = None
        self.rpcbind = None
        self.attachments = {}
        self.uncertain = False
        self.children = []
        self.child_stages = {}
        self.log = self.root/'commands.log'
        self.token = secrets.token_hex(32)
        self.token_path = self.control_mount/'fixture-owner-token'
        self.cfg = self.root/'ganesha.conf'
        self.env = ENV | {'DBUS_SYSTEM_BUS_ADDRESS': 'unix:path=/run/ks-ux19-no-system-bus'}

    def start(self, command, *, stdin=subprocess.DEVNULL, stdout=None, env=None, stage=None):
        # All commands are fixed absolute tools, fixture-generated paths, or the
        # explicitly supplied qualification executables. No shell evaluation.
        stage = stage or Path(command[0]).name
        # Only fixture-owned stage labels and tool basenames, never argv
        # (which can include an owner token).
        with self.log.open('ab') as log:
            log.write(f'\nUX19.3 command start: {stage}\n'.encode('ascii'))
            log.flush()
            child = subprocess.Popen([str(x) for x in command], env=env or self.env,
                                     stdin=stdin, stdout=stdout if stdout is not None else log,
                                     stderr=log, close_fds=True, umask=0o077)
        self.children.append(child)
        self.child_stages[child] = stage
        return child

    def stop(self, child, *, graceful=False):
        if child.poll() is None:
            if graceful:
                child.terminate()
            else:
                child.kill()
            try:
                child.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.uncertain = True
                raise RuntimeError(f'child did not exit; retained PID {child.pid}') from None

    def wait(self, child, timeout=60, *, uncertain_status=None):
        stage = self.child_stages[child]
        try:
            code = child.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            # A killed caller does not establish completion of its remote I/O.
            self.uncertain = True
            self.stop(child)
            raise RuntimeError(f'{stage}: command deadline; remote outcome uncertain') from None
        with self.log.open('ab') as log:
            log.write(f'UX19.3 command exit: {stage} status={code}\n'.encode('ascii'))
        if uncertain_status is not None and (code == uncertain_status or code < 0):
            self.uncertain = True
            raise RuntimeError(f'{stage}: peer completion uncertain (status {code})')
        require(code == 0, f'{stage}: fixture command failed (status {code})')

    def run(self, *command, timeout=60, stage=None, uncertain_status=None):
        self.wait(self.start(command, stage=stage), timeout, uncertain_status=uncertain_status)

    def tool(self, name, *args, timeout=60):
        self.run(self.tools[name], *args, timeout=timeout)

    def client_prefix(self, index):
        child = self.clients[index]
        require(child.poll() is None and ns_identity(child.pid, 'net') != ns_identity('self', 'net'), 'client namespace lost')
        return [self.tools['nsenter'], '-t', str(child.pid), '-n', '-u', '--']

    def ordinary(self, index, *args):
        return self.client_prefix(index) + [self.tools['setpriv'], '--reuid', str(self.uid), '--regid', str(self.gid),
                                           '--clear-groups', '--no-new-privs', '--', *args]

    def setup(self):
        for path in [self.server_mount, self.control_mount, self.recovery, *self.mounts]:
            path.mkdir(mode=0o755 if path != self.recovery else 0o700)
            path.chmod(0o755 if path != self.recovery else 0o700)
        for image, destination, size in ((self.backing, self.server_mount, 128), (self.control_backing, self.control_mount, 32)):
            with image.open('xb') as stream:
                stream.truncate(size * 1024 * 1024)
            self.tool('mkfs.ext4', '-q', '-F', image)
            device = subprocess.check_output([self.tools['losetup'], '--find', '--show', str(image)], env=self.env,
                                             text=True, timeout=10).strip()
            self.attachments[image] = LoopAttachment(image, device)
            verify_private_backing(image, self.uid, self.gid)
            self.tool('mount', '-n', '-i', '-t', 'ext4', '-o', 'rw,nodev,nosuid,noexec', device, destination)
            require(mounted(destination), 'native fixture mount missing')
            destination.chmod(0o711)
        require(self.server_mount.stat().st_dev != self.control_mount.stat().st_dev, 'separate native authority filesystem')
        self.export.mkdir(mode=0o755); self.export.chmod(0o755)
        for name in ('probe', 'media'):
            child = self.export/name; child.mkdir(mode=0o700); os.chown(child, self.uid, self.gid)
        self.state.mkdir(mode=0o700); os.chown(self.state, self.uid, self.gid)
        # The token is a native caller-owned identity, not a password. Keep it
        # outside the exported directory and preserve it across server restart.
        with self.token_path.open('x') as stream:
            stream.write(self.token); stream.flush(); os.fsync(stream.fileno())
        fd = os.open(self.control_mount, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        self.cfg.write_text(config_text(self.export, self.recovery, self.version))
        self.tool('ip', 'link', 'set', 'lo', 'up')
        for index in range(2):
            child = self.start([self.tools['unshare'], '--net', '--uts', '--', self.tools['sleep'], '3600'])
            self.clients.append(child)
            deadline = time.monotonic() + 5
            while child.poll() is None and ns_identity(child.pid, 'net') == ns_identity('self', 'net') and time.monotonic() < deadline:
                time.sleep(0.05)
            require(child.poll() is None and ns_identity(child.pid, 'net') != ns_identity('self', 'net'), 'independent client namespace')
            server_if, client_if, net = f'ksnfs-s{index}', f'ksnfs-c{index}', 41 + index
            self.tool('ip', 'link', 'add', server_if, 'type', 'veth', 'peer', 'name', client_if)
            self.tool('ip', 'link', 'set', client_if, 'netns', str(child.pid))
            self.tool('ip', 'addr', 'add', f'10.231.{net}.1/24', 'dev', server_if)
            self.tool('ip', 'link', 'set', server_if, 'up')
            prefix = self.client_prefix(index)
            require(ns_identity(child.pid, 'uts') != ns_identity('self', 'uts'), 'private client UTS namespace')
            self.run(*prefix, self.tools['hostname'], f'ks-ux19-nfs-client-{index}')
            self.run(*prefix, self.tools['ip'], 'link', 'set', 'lo', 'up')
            self.run(*prefix, self.tools['ip'], 'addr', 'add', f'10.231.{net}.2/24', 'dev', client_if)
            self.run(*prefix, self.tools['ip'], 'link', 'set', client_if, 'up')
        require(all(ns_identity(self.clients[0].pid, kind) != ns_identity(self.clients[1].pid, kind) for kind in ('net', 'uts')), 'distinct client namespaces')
        print('UX19.3 two distinct isolated NFS client network namespaces: PASS', flush=True)
        # Some Ganesha builds register even v4 with a portmapper. Start only a
        # private foreground rpcbind, with no warm-start option or host sockets.
        print('UX19.3 NFS phase: private rpcbind startup', flush=True)
        self.rpcbind = self.start([self.tools['rpcbind'], '-f'], stage='private rpcbind')
        deadline = time.monotonic() + 10
        while self.rpcbind.poll() is None and time.monotonic() < deadline:
            try:
                with socket.create_connection(('127.0.0.1', 111), timeout=0.5):
                    pass
                break
            except OSError:
                time.sleep(0.1)
        else:
            raise RuntimeError('private rpcbind startup failed')

    def start_server(self):
        require(self.server is None or self.server.poll() is not None, 'server already running')
        print('UX19.3 NFS phase: isolated Ganesha startup', flush=True)
        self.server = self.start([self.tools['ganesha.nfsd'], '-F', '-f', self.cfg, '-p', self.root/'ganesha.pid',
                                  '-L', self.root/'ganesha.log'], stage='isolated Ganesha')
        deadline = time.monotonic() + 30
        while self.server.poll() is None and time.monotonic() < deadline:
            try:
                with socket.create_connection(('10.231.41.1', 2049), timeout=0.5):
                    pass
                break
            except OSError:
                time.sleep(0.2)
        else:
            raise RuntimeError('isolated Ganesha did not listen; see retained log')
        # Respect the configured grace period, not a repeated workload retry.
        time.sleep(12)
        require(self.server.poll() is None, 'isolated Ganesha exited')
        print('UX19.3 NFS isolated server listening after grace: PASS', flush=True)

    def mount(self, index):
        path = self.mounts[index]
        require(not mounted(path), 'mountpoint already occupied')
        print(f'UX19.3 NFS phase: client {index} mount', flush=True)
        self.run(*self.client_prefix(index), self.tools['mount'], '-n', '-t', 'nfs', '-o',
                 f'vers={self.version},proto=tcp,hard,sec=sys,local_lock=none,lookupcache=none,retry=0,nodev,nosuid,noexec,clientaddr=10.231.{41+index}.2',
                 f'10.231.{41+index}.1:/evidence', path, timeout=40, stage=f'client {index} NFS mount')
        rows = mount_rows(path)
        require(len(rows) == 1, 'actual NFS mount missing or ambiguous')
        name, source, options = rows[0].split(b' - ', 1)[1].split(b' ')
        require(name == b'nfs4' and source == f'10.231.{41+index}.1:/evidence'.encode() and
                f'vers={self.version}'.encode() in options.split(b','), 'actual NFS mount source/version')
        print(f'UX19.3 NFS client {index} negotiated mount: PASS', flush=True)

    def unmount(self, index):
        if mounted(self.mounts[index]):
            self.run(*self.client_prefix(index), self.tools['umount'], '-n', self.mounts[index], timeout=30, stage=f'client {index} NFS unmount')
        require(not mounted(self.mounts[index]), 'NFS mount remains')

    def qualify(self, binary, desktop):
        self.start_server()
        for index in range(2):
            self.mount(index)
        # Userland capability probe is executed in the first client namespace;
        # its second descriptor belongs to the independently mounted second client.
        probe = Path(__file__).resolve().parent/'ux19_network_capability.py'
        print('UX19.3 NFS phase: ordinary-user two-view capability probe', flush=True)
        self.run(*self.ordinary(0, sys.executable, '-I', '-B', probe, '--disposable-test-share', '--desktop', desktop,
                                '--first', self.mounts[0]/'probe', '--second', self.mounts[1]/'probe'), timeout=60,
                 stage='ordinary-user two-view capability probe', uncertain_status=2)
        print('UX19.3 NFS two-view capability probe: PASS', flush=True)
        # A server-side root-squashed client must not read the private media directory.
        print('UX19.3 NFS phase: root-squash denial', flush=True)
        self.run(*self.client_prefix(0), sys.executable, '-I', '-B', '-c',
                 'import os,sys,errno\ntry: os.listdir(sys.argv[1])\nexcept OSError as e: sys.exit(0 if e.errno in (errno.EACCES,errno.EPERM) else 2)\nelse: sys.exit(1)',
                 self.mounts[0]/'media', timeout=10, stage='root-squash private-directory denial')
        print('UX19.3 NFS export private permissions and root squash: PASS', flush=True)
        def args(index, mode, token=None):
            return self.ordinary(index, binary, mode, self.state, self.mounts[index]/'media', token or self.token)
        output = self.root/'owner.log'
        with output.open('wb') as log:
            owner = self.start(args(0, '--ux19-nfs-seed'), stdin=subprocess.PIPE, stdout=log, stage='scoped NFS owner seed')
        deadline = time.monotonic() + 60
        while owner.poll() is None and time.monotonic() < deadline:
            if b'UX19.3 NFS scoped native authority committed: READY\n' in output.read_bytes():
                break
            time.sleep(0.1)
        else:
            if owner.poll() is None:
                self.uncertain = True
                self.stop(owner)
            raise RuntimeError('scoped NFS owner did not establish commitment')
        self.run(*args(1, '--ux19-nfs-blocked'), timeout=20, stage='independent client competing owner')
        owner.stdin.write(b'release\n'); owner.stdin.flush(); owner.stdin.close()
        self.wait(owner, 30)
        print(output.read_text(), end='', flush=True)
        self.run(*args(1, '--ux19-nfs-peer'), timeout=20, stage='independent client released owner')
        self.run(*args(1, '--ux19-nfs-foreign', secrets.token_hex(32)), timeout=20, stage='foreign authority token refusal')
        self.unmount(1); self.unmount(0)
        # An exposed ordinary local directory must not become the old NFS owner.
        fallback = self.mounts[0]/'media'; fallback.mkdir(mode=0o700); os.chown(fallback, self.uid, self.gid)
        before = bounded_file(self.state/'direct.v1', 64*1024)
        self.run(*args(0, '--ux19-nfs-detached'), timeout=10, stage='detached destination refusal')
        require(not any(fallback.iterdir()) and bounded_file(self.state/'direct.v1', 64*1024) == before, 'detached NFS mountpoint or authority modified')
        fallback.rmdir()
        # Clean server restart with all clients and leases closed. This is not
        # server-crash/partition fencing or live lock reclaim qualification.
        self.stop(self.server, graceful=True)
        require(self.server.returncode == 0, "Ganesha clean shutdown failed")
        self.server = None
        self.start_server(); self.mount(0); self.mount(1)
        persisted_token = bounded_file(self.token_path, 64).decode('ascii')
        require(persisted_token == self.token, 'trusted native owner token changed')
        self.token = persisted_token
        self.run(*args(0, '--ux19-nfs-reopen'), timeout=60, stage='scoped owner remount')
        self.run(*args(1, '--ux19-nfs-peer'), timeout=20, stage='independent client released owner')
        self.unmount(1); self.unmount(0)
        self.stop(self.server, graceful=True)
        require(self.server.returncode == 0, "Ganesha final clean shutdown failed")
        self.server = None
        reconcile(self.state, self.export/'media', self.mounts[0]/'media', self.token, self.uid)
        print(f'UX19.3 NFSv{self.version} scoped immutable authority and clean restart: PASS', flush=True)

    def cleanup(self, complete):
        # Stop only known children. Leave the server and backing file alone if
        # any remote operation or child exit remains uncertain.
        if self.uncertain:
            raise RuntimeError('remote outcome uncertain; refusing cleanup')
        for child in self.children:
            if child is not self.server and child is not self.rpcbind and child not in self.clients and child.poll() is None:
                self.stop(child)
        for index in reversed(range(len(self.clients))):
            self.unmount(index)
        if self.server is not None:
            self.stop(self.server, graceful=True)
        if self.rpcbind is not None:
            self.stop(self.rpcbind, graceful=True)
        for child in self.clients:
            self.stop(child)
        for destination in (self.server_mount, self.control_mount):
            if mounted(destination):
                self.tool('umount', '-n', destination, timeout=30)
            require(not mounted(destination), 'native fixture filesystem remains mounted')
        for attachment in self.attachments.values():
            attachment.detach()
        for image in (self.backing, self.control_backing):
            if image.exists():
                require(not associated_loops(image), 'backing loop still attached')
        if complete:
            # Remote mountpoints and the backing filesystem are verified absent.
            shutil.rmtree(self.root)
            print('UX19.3 verified NFS fixture mount, process and loop cleanup: PASS', flush=True)
        else:
            print(f'UX19.3 failed NFS fixture retained: {self.root}', flush=True)


def qualify(tools, version, binary, desktop):
    require(os.geteuid() == 0, 'explicit administrator fixture execution required')
    uid = int(os.environ.get('SUDO_UID', '0')); gid = int(os.environ.get('SUDO_GID', '0'))
    require(uid not in (0, 65534) and gid != 0 and pwd.getpwuid(uid).pw_gid == gid, 'ordinary sudo caller required')
    old_mount, old_net = ns_identity('self', 'mnt'), ns_identity('self', 'net')
    os.unshare(os.CLONE_NEWNS | os.CLONE_NEWNET)
    require(ns_identity('self', 'mnt') != old_mount and ns_identity('self', 'net') != old_net, 'private namespaces required')
    subprocess.run([tools['mount'], '--make-rprivate', '/'], env=ENV, check=True, timeout=10)
    # Prevent server daemons from accessing host pathname-based service sockets.
    subprocess.run([tools['mount'], '-n', '-t', 'tmpfs', '-o', 'mode=0755,nodev,nosuid,noexec', 'tmpfs', '/run'],
                   env=ENV, check=True, timeout=10)
    for path in (Path('/run/ganesha'), Path('/run/rpcbind')):
        path.mkdir(mode=0o755)
    fixture = Fixture(tools, version, uid, gid)
    complete = False
    try:
        fixture.setup(); fixture.qualify(binary, desktop); complete = True
    except RuntimeError as error:
        # Report the original fixed fixture assertion even if cleanup fails.
        print(f'UX19.3 primary fixture failure: {error}', file=sys.stderr, flush=True)
        raise
    finally:
        if not complete:
            print(f'Inspect {fixture.log}, {fixture.root}/ganesha.log and (if created) {fixture.root}/owner.log',
                  file=sys.stderr, flush=True)
        try:
            fixture.cleanup(complete)
        except (OSError, RuntimeError, subprocess.SubprocessError) as error:
            print(f'UX19.3 cleanup uncertain; retained {fixture.root}; known PIDs: {[p.pid for p in fixture.children if p.poll() is None]}',
                  file=sys.stderr, flush=True)
            raise RuntimeError('NFS fixture cleanup not established') from error
    print(f'UX19.3 actual NFSv{version} scoped qualification candidate: PASS', flush=True)


def command_diagnostic_selftest():
    with tempfile.TemporaryDirectory(prefix='ks-ux19-nfs-diagnostic-', dir='/var/tmp') as root:
        fixture = Fixture.__new__(Fixture)
        fixture.log = Path(root)/'commands.log'
        fixture.env = ENV
        fixture.children = []
        fixture.child_stages = {}
        fixture.uncertain = False
        for status, uncertain in ((0, False), (1, False), (2, True)):
            stage = f'diagnostic child {status}'
            try:
                fixture.run(sys.executable, '-I', '-B', '-c', f'import sys; sys.exit({status})',
                            stage=stage, uncertain_status=2)
            except RuntimeError as error:
                require(status != 0 and stage in str(error) and str(status) in str(error), 'missing child failure stage')
            else:
                require(status == 0, 'failed diagnostic child accepted')
            require(fixture.uncertain == uncertain, 'incorrect uncertain child outcome')
        fixture.uncertain = False
        try:
            fixture.run(sys.executable, '-I', '-B', '-c', 'import time; time.sleep(5)',
                        stage='diagnostic child deadline', timeout=0.1, uncertain_status=2)
        except RuntimeError as error:
            require('diagnostic child deadline' in str(error) and fixture.uncertain, 'missing uncertain deadline')
        else:
            raise RuntimeError('timed-out diagnostic child accepted')
        log = fixture.log.read_text()
        require(all(f'UX19.3 command exit: diagnostic child {status} status={status}' in log for status in (0, 1, 2)),
                'missing child completion log')
    print('UX19.3 NFS fixture named failure and uncertain peer outcome controls: PASS')


def selftest():
    command_diagnostic_selftest()
    cfg = config_text(Path('/var/tmp/ks-ux19-nfs-test/server/export'), Path('/var/tmp/ks-ux19-nfs-test/recovery'), '4.1')
    require('Protocols = 4;' in cfg and 'Access_Type = None;' in cfg and 'Squash = Root_Squash;' in cfg and
            'Clients = 10.231.41.2, 10.231.42.2;' in cfg and 'NFS_Commit = true;' in cfg, 'restricted export config')
    for path, version in ((Path('/etc'), '4.1'), (Path('/var/tmp/ks-ux19-nfs-evil;'), '4.1'),
                          (Path('/var/tmp/ks-ux19-nfs-test'), '3')):
        try:
            config_text(path, Path('/var/tmp/ks-ux19-nfs-test/recovery'), version)
        except RuntimeError:
            pass
        else:
            raise RuntimeError('invalid fixture config accepted')
    # Independent reader controls use local synthetic authority bytes only.
    with tempfile.TemporaryDirectory(prefix='ks-ux19-nfs-ref-', dir='/var/tmp') as root:
        root = Path(root); state = root/'state'; media = root/'media'
        state.mkdir(mode=0o700); media.mkdir(mode=0o700)
        token = 'a'*64; (media/'ks-owner-v1').write_bytes(token.encode())
        marker = b'KNETSENTRY-DIRECT-MEDIA-V1\n' + b'b'*32
        expected = {'event-1.raw': b'synthetic raw record', 'event-2.raw': b'second synthetic raw record',
                    'head': b'second head', 'store.id': b'synthetic store identity'}
        def make_ref(index, content):
            name = f'ks-object-{index:032x}'
            (media/name).write_bytes(content)
            return f'{name}\n{sha(content)}\n{len(content)}\n'
        body = 'KNETSENTRY-DIRECT-RAW-V2\n4\n' + 'c'*64 + '\n' + sha(os.fsencode(media)) + '\n'
        body += make_ref(0, marker) + '4\n'
        for index, (key, value) in enumerate(sorted(expected.items()), 1):
            body += key + '\n' + make_ref(index, value)
        data = sha(body.encode()).encode() + b'\n' + body.encode()
        (state/'direct.v1').write_bytes(data)
        reconcile(state, media, media, token, os.geteuid(), report=False)
        bad = media/'ks-object-00000000000000000000000000000001'
        original = bad.read_bytes()
        bad.write_bytes(b'x'*len(original))
        try:
            reconcile(state, media, media, token, os.geteuid(), report=False)
        except RuntimeError:
            pass
        else:
            raise RuntimeError('corrupted server-side object accepted')
        bad.write_bytes(original)
        for wrong_path, wrong_token in ((root/'other', token), (media, 'b'*64)):
            try:
                reconcile(state, media, wrong_path, wrong_token, os.geteuid(), report=False)
            except RuntimeError:
                pass
            else:
                raise RuntimeError('incorrect authority path or token accepted')
        (state/'direct.v1.pending').write_bytes(data)
        try:
            reconcile(state, media, media, token, os.geteuid(), report=False)
        except RuntimeError:
            pass
        else:
            raise RuntimeError('unresolved native authority accepted')
    print('UX19.3 independent NFS reconciliation local controls: PASS (not actual server qualification)')
    print('UX19.3 isolated NFS fixture configuration controls: PASS (not actual server qualification)')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--prerequisites', action='store_true'); mode.add_argument('--selftest', action='store_true')
    mode.add_argument('--version', choices=VERSIONS)
    parser.add_argument('--binary', type=Path); parser.add_argument('--desktop', type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    if args.selftest:
        selftest(); return
    tools = prerequisites()
    if args.prerequisites:
        return
    require(args.binary is not None and args.desktop is not None, 'qualification executables required')
    binary, desktop = args.binary.resolve(strict=True), args.desktop.resolve(strict=True)
    require(binary.is_file() and desktop.is_file() and os.access(binary, os.X_OK) and os.access(desktop, os.X_OK), 'qualification executable missing')
    qualify(tools, args.version, binary, desktop)


if __name__ == '__main__':
    try:
        main()
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
        print(f'UX19.3 NFS qualification refused: {error}', file=sys.stderr)
        sys.exit(1)
