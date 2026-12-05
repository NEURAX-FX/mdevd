#!/usr/bin/env python3
# ISC license. Run after make: python3 tools/test-node-manager.py [--udev]
import os
from pathlib import Path
import re
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import time


ROOT = Path(__file__).resolve().parents[1]
UDEVD = Path('/usr/lib/systemd/systemd-udevd')


def run(*args, **kw):
    return subprocess.run(args, check=True, text=True, timeout=5, **kw)


def expect_exit(code, *args):
    result = subprocess.run(args, capture_output=True, text=True, timeout=5)
    assert result.returncode == code, result


def wait_for(check, seconds=2):
    deadline = time.monotonic() + seconds
    while not check():
        if time.monotonic() >= deadline:
            raise AssertionError(f'timed out: {check.__name__}')
        time.sleep(0.01)


def mount(*args):
    run('mount', *args)


def node(path, major, minor, kind=stat.S_IFCHR, mode=None):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return False
    return (stat.S_IFMT(info.st_mode), info.st_rdev) == (kind, os.makedev(major, minor)) and (
        mode is None or stat.S_IMODE(info.st_mode) == mode
    )


def event(action, name, major=1, minor=3, *, devpath='/devices/virtual/mem/test',
          subsystem='mem', extra=()):
    # The kernel appends SEQNUM and delivers this only in our private netns.
    props = [f'{action}@{devpath}', f'ACTION={action}', f'DEVPATH={devpath}',
             f'SUBSYSTEM={subsystem}', f'DEVNAME={name}', f'MAJOR={major}',
             f'MINOR={minor}', *extra]
    payload = b'\0'.join(p.encode() for p in props) + b'\0'
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 15) as nl:
        nl.settimeout(2)
        nl.bind((0, 0))
        header = struct.pack('=IHHII', 16 + len(payload), 0x10, 5, 1, nl.getsockname()[0])
        nl.sendto(header + payload, (0, 0))
        reply = nl.recv(8192)
        assert struct.unpack_from('=H', reply, 4)[0] == 2, reply  # NLMSG_ERROR/ack
        error, = struct.unpack_from('=i', reply, 16)
        if error:
            raise OSError(-error, os.strerror(-error))


def stop(proc):
    if proc.poll() is None:
        proc.send_signal(signal.SIGCONT)
        proc.terminate()
        try:
            proc.wait(3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(3)


def make_sysdev(sysfs, name, major, minor, kind='char'):
    target = sysfs / 'devices/virtual' / kind / name.replace('/', '-')
    target.mkdir(parents=True)
    (target / 'uevent').write_text(f'DEVNAME={name}\nMAJOR={major}\nMINOR={minor}\n')
    (target / 'subsystem').symlink_to('sysfs/block' if kind == 'block' else 'sysfs/mem')
    (sysfs / 'dev' / kind / f'{major}:{minor}').symlink_to('../../' + str(target.relative_to(sysfs)))
    return target


def core(work):
    dev, sysfs = work / 'dev', work / 'sys'
    dev.mkdir()
    mount('-t', 'tmpfs', '-o', 'mode=0755', 'tmpfs', dev)
    for kind in ('char', 'block'):
        (sysfs / 'dev' / kind).mkdir(parents=True)
    make_sysdev(sysfs, 'input/cold', 1, 5)
    make_sysdev(sysfs, 'cold-block', 7, 16, 'block')
    make_sysdev(sysfs, 'covered', 1, 3)
    make_sysdev(sysfs, 'blocked', 1, 7)
    make_sysdev(sysfs, 'fallback', 1, 8)
    mount('--bind', sysfs, sysfs)
    mount('-o', 'remount,bind,ro', sysfs)

    os.mknod(dev / 'covered', stat.S_IFCHR | 0o644, os.makedev(1, 7))
    os.mknod(dev / 'mount-source', stat.S_IFCHR | 0o620, os.makedev(1, 7))
    (dev / 'mount-source').chmod(0o620)
    mount('--bind', dev / 'mount-source', dev / 'covered')
    (dev / 'static-link').symlink_to('keep-me')
    rules = work / 'mdev.conf'
    marker = work / 'command-ran'
    rules.write_text(f'blocked 0:0 0666 !\n.* 0:0 0666 @touch {marker}\n')
    static = work / 'nodes'
    static.mkdir()
    (static / '10-first.conf').write_text('d sticky 01777\nl ordered first\n')
    (static / '20-second.conf').write_text(
        'l ordered second\nl static-link unwanted\nc char%M-%n-%m-%% 1 3-4 0640\nb block%n 7 10-11 0600\n'
    )
    (static / 'ignored.txt').write_text('d unwanted\n')
    modules = work / 'modules.devname'
    modules.write_text('# depmod\nmy_char module-char c1:9\nmy_block module-block b7:12\n')
    seq = work / 'seq'
    cmd = [ROOT / 'mdevd', '-d', dev, '-s', sysfs, '-f', rules, '-T', static, '-M', modules, '-q', seq]
    run(*cmd, '-N', '-d', work / 'not-mounted')
    expect_exit(100, *cmd, '-N', '-s', 'relative')
    expect_exit(2, *cmd, '-N', '-M', work / 'missing')
    bad = static / '30-invalid.conf'
    for declaration in ('d ../escape', 'c range%% 1 3-4', 'b range%n 7 0-4096', 'd mode 10000'):
        bad.write_text(declaration + '\n')
        expect_exit(2, *cmd, '-N')
    bad.unlink()
    assert not seq.exists() and not (dev / 'sticky').exists()

    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as notify:
        notify_addr = '\0mdevd-test-' + str(work.name)
        notify.bind(notify_addr)
        notify.settimeout(3)
        env = dict(os.environ, NOTIFY_SOCKET='@' + notify_addr[1:])
        disabled = subprocess.Popen([*cmd, '-u', '-P'], env=env)
        try:
            assert notify.recv(256) == b'READY=1'
            assert not (dev / 'input/cold').exists()
        finally:
            stop(disabled)
        assert notify.recv(256) == b'STOPPING=1'

        rfd, wfd = os.pipe()
        daemon = subprocess.Popen([*cmd, '-u', '-D', str(wfd)], env=env, pass_fds=(wfd,))
        os.close(wfd)
        try:
            assert notify.recv(256) == b'READY=1'
            with os.fdopen(rfd, 'rb') as readiness:
                assert readiness.read() == b'\n'
            assert seq.read_text() == f'0 {daemon.pid}\n'
            assert node(dev / 'input/cold', 1, 5, mode=0o600)
            assert node(dev / 'cold-block', 7, 16, stat.S_IFBLK)
            assert node(dev / 'covered', 1, 7, mode=0o620)
            assert not (dev / 'blocked').exists() and not marker.exists()
            assert stat.S_IMODE((dev / 'sticky').stat().st_mode) == 0o1777
            assert (dev / 'ordered').readlink() == Path('first')
            assert (dev / 'static-link').readlink() == Path('keep-me')
            assert not (dev / 'unwanted').exists()
            for i in range(2):
                assert node(dev / f'char1-{i}-{i + 3}-%', 1, i + 3, mode=0o640)
                assert node(dev / f'block{i}', 7, i + 10, stat.S_IFBLK)
            assert node(dev / 'module-char', 1, 9, mode=0o600)
            assert node(dev / 'module-block', 7, 12, stat.S_IFBLK)

            def seqnum():
                return int(seq.read_text().split()[0])

            def dispatch(*args, **kw):
                before = seqnum()
                event(*args, **kw)
                wait_for(lambda: seqnum() > before)
                return seqnum()

            number = dispatch('change', 'dynamic/node', extra=('DEVMODE=0620', 'DEVUID=123', 'DEVGID=456'))
            p = dev / 'dynamic/node'
            assert node(p, 1, 3, mode=0o620)
            assert (p.stat().st_uid, p.stat().st_gid) == (123, 456)
            p.chmod(0o660)
            dispatch('add', 'dynamic/node')
            assert node(p, 1, 3, mode=0o660)
            dispatch('remove', 'dynamic/node', 1, 5)
            assert p.exists()
            dispatch('remove', 'dynamic/node')
            assert not p.parent.exists()
            dispatch('remove', 'covered')
            assert node(dev / 'covered', 1, 7)
            dispatch('add', 'blocked')
            assert not (dev / 'blocked').exists() and not marker.exists()
            dispatch('add', 'firmware-only', extra=('FIRMWARE=unused',))
            assert not (dev / 'firmware-only').exists()
            dispatch('add', '../outside')
            assert not (work / 'outside').exists()

            rules.write_text(f'.* 0:0 0666 @touch {marker}\n')
            with (static / '10-first.conf').open('a') as cfg:
                cfg.write('d after-reload 0700\n')
            with modules.open('a') as cfg:
                cfg.write('extra extra c1:7\n')
            daemon.send_signal(signal.SIGHUP)
            assert re.fullmatch(rb'RELOADING=1\nMONOTONIC_USEC=[1-9][0-9]*', notify.recv(256))
            assert notify.recv(256) == b'READY=1'
            assert (dev / 'after-reload').is_dir() and node(dev / 'extra', 1, 7)
            assert not (dev / 'blocked').exists()  # no second sysfs scan
            dispatch('add', 'blocked')
            dispatch('remove', 'fallback', 1, 8)
            assert node(dev / 'blocked', 1, 3) and not marker.exists()
            assert seqnum() > number
            sync_cases(work, dev, sysfs, seq, seqnum())
        finally:
            stop(daemon)
        assert daemon.returncode == 0 and notify.recv(256) == b'STOPPING=1'
        assert not seq.exists()
    run(*cmd, '-N', '-m')  # default depmod search; absence is allowed
    print('PASS: tmpfs, read-only sysfs, static nodes/ranges, modules.devname, node-only hotplug, reload and IPC')


def sync_cases(work, dev, sysfs, live_seq, seqnum):
    def helper(expected, name, *, seq=live_seq, number=seqnum, options=(), minor=3):
        cmd = [ROOT / 'mdevd-sync', '-d', dev, '-s', sysfs, '-q', seq, *options]
        env = dict(ACTION='add', SEQNUM=str(number), DEVNAME=str(dev / name), SUBSYSTEM='mem', MAJOR='1', MINOR=str(minor))
        result = run(*cmd, env=env, capture_output=True)
        assert result.stdout == f'MDEVD_SYNC={expected}\n', result

    absent = work / 'absent-seq'
    helper('ready', 'blocked', seq=absent)
    helper('ignored', '../outside')
    helper('ignored', '../outside', seq=absent, options=('-F',))
    expect_exit(100, ROOT / 'mdevd-sync', '-q', 'relative')
    helper('missing', 'no-node', options=('-F',))
    helper('timeout', 'no-node', number=seqnum + 1, options=('-t', '30'))
    helper('unavailable', 'no-node', seq=absent)
    bad = work / 'bad-seq'
    bad.write_text(f'{seqnum} 0\n')
    helper('error', 'no-node', seq=bad)
    stale = work / 'stale-seq'
    stale.write_text(f'{seqnum} 2147483647\n')
    helper('unavailable', 'no-node', seq=stale, number=seqnum + 1)
    helper('missing', 'fallback', seq=stale, minor=8, options=('-F',))
    fifo = work / 'seq-fifo'
    os.mkfifo(fifo)
    helper('error', 'no-node', seq=fifo)
    helper('unavailable', 'nonexistent', seq=absent, options=('-F',))
    helper('unavailable', 'covered', seq=absent, options=('-F',))
    assert node(dev / 'covered', 1, 7, mode=0o620)
    helper('ignored', 'blocked', seq=absent, number=2**64)
    helper('missing', 'fallback', minor=8, options=('-F',))
    assert not (dev / 'fallback').exists()
    helper('fallback', 'fallback', seq=absent, minor=8, options=('-F',))
    assert node(dev / 'fallback', 1, 8, mode=0o600)
    published = work / 'published'
    published.write_text(f'0 {os.getpid()}\n')
    cmd = [ROOT / 'mdevd-sync', '-d', dev, '-q', published, '-t', '1200']
    env = dict(ACTION='add', SEQNUM='17', DEVNAME='raced', SUBSYSTEM='mem', MAJOR='1', MINOR='3')
    with subprocess.Popen(cmd, env=env, stdout=subprocess.PIPE, text=True) as client:
        time.sleep(0.05)
        os.mknod(dev / 'raced', stat.S_IFCHR | 0o600, os.makedev(1, 3))
        replacement = work / 'replacement'
        replacement.write_text(f'17 {os.getpid()}\n')
        replacement.replace(published)
        assert client.communicate(timeout=2)[0] == 'MDEVD_SYNC=ready\n'
        assert client.returncode == 0


def legacy(work):
    dev = work / 'legacy-dev'
    dev.mkdir()
    seq = work / 'legacy-seq'
    conf = work / 'legacy.conf'
    marker = work / 'legacy-command'
    conf.write_text(f'legacy 0:0 0640 >renamed @echo "$MDEV" >{marker}\n')
    proc = subprocess.Popen([ROOT / 'mdevd', '-d', dev, '-f', conf, '-q', seq])
    try:
        wait_for(seq.exists)
        event('add', 'legacy')
        wait_for(lambda: int(seq.read_text().split()[0]) > 0)
        assert (dev / 'legacy').is_symlink() and node(dev / 'renamed', 1, 3, mode=0o640)
        assert marker.read_text() == 'renamed\n'
        event('remove', 'legacy')
        wait_for(lambda: not (dev / 'renamed').exists())
        assert not (dev / 'legacy').is_symlink()
    finally:
        stop(proc)
    print('PASS: legacy mdev.conf permissions, aliases and commands')


def coldplug(work):
    sysfs = work / 'replay'
    bus = sysfs / 'bus/unit/devices'
    klass = sysfs / 'class/unit'
    bus.mkdir(parents=True)
    klass.mkdir(parents=True)
    (sysfs / 'bus/no-devices').mkdir()
    for root in (bus, klass):
        (root / 'ok').mkdir()
        (root / 'ok/uevent').write_text('')
        (root / 'missing').mkdir()
        (root / 'full').mkdir()
        (root / 'full/uevent').symlink_to('/dev/full')
    cmd = [ROOT / 'mdevd-coldplug', '-s', sysfs]
    result = run(*cmd, '-v', '0', capture_output=True)
    assert not result.stderr and (bus / 'ok/uevent').read_text() == 'add\n'
    result = run(*cmd, '-v', '2', capture_output=True)
    assert 'write to ' in result.stderr and 'missing/uevent' in result.stderr
    expect_exit(100, ROOT / 'mdevd-coldplug', '-s', 'relative')
    mount('--bind', sysfs, sysfs)
    mount('-o', 'remount,bind,ro', sysfs)
    # No successful writes, so -O must not wait for a completion event.
    result = run(*cmd, '-v', '0', '-O', '2', capture_output=True)
    assert not result.stderr
    print('PASS: standalone replay, alternate sysfs, write errors and read-only -O')


def udev(work):
    mount('-t', 'tmpfs', '-o', 'mode=0755', 'tmpfs', '/run')
    mount('-t', 'tmpfs', '-o', 'mode=0755', 'tmpfs', '/dev')
    mount('--bind', '/sys', '/sys')
    mount('-o', 'remount,bind,ro', '/sys')
    for vendor in ('/etc/udev/rules.d', '/usr/lib/udev/rules.d', '/usr/local/lib/udev/rules.d'):
        if Path(vendor).is_dir():
            mount('-t', 'tmpfs', 'tmpfs', vendor)
    os.mknod('/dev/null', stat.S_IFCHR | 0o666, os.makedev(1, 3))
    seq = Path('/run/mdevd/seq')
    seq.parent.mkdir()
    rule_dir = Path('/run/udev/rules.d')
    rule_dir.mkdir(parents=True)
    sample = (ROOT / 'examples/systemd/00-mdevd-sync.rules').read_text()
    # The only test adaptation is using the just-built helper instead of installing it.
    rule = rule_dir / '00-mdevd-sync.rules'
    rule.write_text(sample.replace('/usr/local/bin/mdevd-sync', str(ROOT / 'mdevd-sync')))
    (rule_dir / '01-test-node-policy.rules').write_text(
        'ACTION=="add", KERNEL=="zero", ENV{MDEVD_SYNC}=="ready", MODE:="0641", SYMLINK+="mdevd-test-zero"\n'
    )
    run('udevadm', 'verify', rule)
    zero = Path('/dev/zero')
    path = os.path.realpath('/sys/dev/char/1:5').removeprefix('/sys')
    assert path.startswith('/devices/')
    daemon = subprocess.Popen([ROOT / 'mdevd', '-f', '/dev/null', '-u', '-P', '-q', seq])
    try:
        wait_for(seq.exists)
        with (work / 'udevd.log').open('w+') as log:
            policy = subprocess.Popen([UDEVD], stdout=log, stderr=log)
            try:
                wait_for(lambda: Path('/run/udev/control').exists())
                run('udevadm', 'control', '--ping', '--timeout=2')
                daemon.send_signal(signal.SIGSTOP)
                event('add', 'zero', 1, 5, devpath=path)
                def helper_waiting():
                    expected = os.fsencode(ROOT / 'mdevd-sync')
                    for entry in Path('/proc').glob('[0-9]*/cmdline'):
                        try:
                            if entry.read_bytes().split(b'\0', 1)[0] == expected:
                                return True
                        except (FileNotFoundError, ProcessLookupError):
                            pass
                    return False

                wait_for(helper_waiting)
                assert not zero.exists() and not Path('/dev/mdevd-test-zero').exists()
                daemon.send_signal(signal.SIGCONT)
                wait_for(lambda: node(zero, 1, 5, mode=0o641))
                assert Path('/dev/mdevd-test-zero').samefile(zero)
                event('remove', 'zero', 1, 5, devpath=path)
                wait_for(lambda: not zero.exists() and not Path('/dev/mdevd-test-zero').is_symlink())
            except Exception:
                log.seek(0)
                print(log.read(), file=sys.stderr)
                raise
            finally:
                stop(policy)
    finally:
        stop(daemon)
    print('PASS: unmodified systemd-udevd used the sync rule before setting mode and creating a symlink')


def main():
    if len(sys.argv) == 6 and sys.argv[1] == '--isolated':
        work, parent_mnt, parent_net, use_udev = sys.argv[2:]
        if os.readlink('/proc/self/ns/mnt') == parent_mnt or os.readlink('/proc/self/ns/net') == parent_net:
            raise SystemExit('test needs new mount and network namespaces')
        core(Path(work))
        legacy(Path(work))
        coldplug(Path(work))
        if use_udev == 'yes':
            udev(Path(work))
        return
    if sys.argv[1:] not in ([], ['--udev']):
        raise SystemExit(f'usage: {sys.argv[0]} [--udev]')
    with tempfile.TemporaryDirectory(prefix='mdevd-test-') as work:
        subprocess.run(['unshare', '--mount', '--propagation', 'private', '--net', '--pid', '--fork', '--kill-child', '--mount-proc',
                        sys.executable, __file__, '--isolated', work, os.readlink('/proc/self/ns/mnt'),
                        os.readlink('/proc/self/ns/net'), 'yes' if sys.argv[1:] else 'no'], check=True, timeout=30)


if __name__ == '__main__':
    main()
