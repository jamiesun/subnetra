#!/usr/bin/env python3
"""Linux scale, interoperability and routed LAN acceptance. No external network.

Run as root: sites.py HUB_PREFIX SPOKE_PREFIX V090_PREFIX V0100_PREFIX
Each prefix contains bin/{subnetrad,subnetra}. HUB_PREFIX also has tools/.
"""
import concurrent.futures
import copy
import json
import os
from pathlib import Path
import socket
import subprocess as sp
import sys
import tempfile
import threading
import time


hub, small, v09, v10 = map(lambda x: Path(x).resolve(), sys.argv[1:])
names = ['noc', 'east', 'west', 'legacy'] + [f'site-{n}' for n in range(6, 130)]
inventory = dict(hub='10.100.1.1:18020', subnet='10.70.0.0/24', spokes=names,
                 underlay_subnets=['10.100.1.0/24'])
exports = {'east': ['192.168.10.0/24', '172.16.10.0/24'],
           'west': ['192.168.20.0/24', '172.16.20.0/24']}
exports.update({name: [f'10.90.{i}.0/24'] for i, name in enumerate(names[4:])})
groups = [['noc', name] for name in exports]
processes, namespaces = {}, []


def run(*cmd, **opts):
    return sp.check_output(cmd, text=True, timeout=15, **opts)


def ns(i):
    return f'snr-{os.getpid()}-{i}'


def inside(i, *cmd):
    return ['ip', 'netns', 'exec', ns(i), *cmd]


def ip(i, *cmd):
    return run('ip', '-n', ns(i), *cmd)


def new_ns(i):
    run('ip', 'netns', 'add', ns(i))
    namespaces.append(ns(i))
    ip(i, 'link', 'set', 'lo', 'up')


def connect(i, j, a, b):
    ip(i, 'link', 'add', a, 'type', 'veth', 'peer', 'name', b, 'netns', ns(j))
    ip(i, 'link', 'set', a, 'up')
    ip(j, 'link', 'set', b, 'up')


def topology():
    new_ns(1)
    ip(1, 'link', 'add', 'br0', 'type', 'bridge')
    ip(1, 'link', 'set', 'br0', 'up')
    ip(1, 'addr', 'add', '10.100.1.1/24', 'dev', 'br0')
    for i in range(2, 130):
        new_ns(i)
        connect(1, i, f'p{i}', 'wan')
        ip(1, 'link', 'set', f'p{i}', 'master', 'br0')
        ip(i, 'addr', 'add', f'10.100.1.{i}/24', 'dev', 'wan')
        ip(i, 'route', 'add', 'default', 'via', '10.100.1.1')
    # The LAN hosts run no tunnel software. Only their branch routers forward.
    for i, prefix in [(3, '192.168.10'), (4, '192.168.20')]:
        new_ns(i+200)
        connect(i, i+200, 'lan', 'eth0')
        ip(i, 'addr', 'add', prefix + '.1/24', 'dev', 'lan')
        ip(i+200, 'addr', 'add', prefix + '.2/24', 'dev', 'eth0')
        ip(i+200, 'route', 'add', 'default', 'via', prefix + '.1')
        run(*inside(i, 'sh', '-ec', 'echo 1 > /proc/sys/net/ipv4/ip_forward'))
    ip(3, 'addr', 'add', '172.16.10.1/24', 'dev', 'lan')


def generate(data, valid=True):
    path = work / 'inventory.json'
    path.write_text(json.dumps(data))
    result = sp.run([hub/'tools/config-gen', '--inventory', path, '--out', mesh],
                    capture_output=True, text=True, timeout=15)
    assert (result.returncode == 0) == valid, result.stderr


def cfg(i):
    return mesh / ('hub.json' if i == 1 else f'spoke-{names[i-2]}.json')


def control(*args, binary=hub):
    return run(*inside(1, binary/'bin/subnetra', *args), env=dict(os.environ, SUBNETRA_SOCK=str(work/'s1')))


def status():
    return json.loads(control('status', '--json'))


def stop(i):
    p = processes.pop(i)
    p.terminate()
    p.wait(timeout=4)
    (work/f's{i}').unlink(missing_ok=True)


def start(i, binary):
    if i in processes:
        stop(i)
    sock = work/f's{i}'
    cmd = [binary/'bin/subnetrad', '--config', cfg(i)]
    plan = run(*cmd, '--print-network-plan', stderr=sp.STDOUT)
    before = ip(i, 'route', 'show', 'default')
    p = sp.Popen(inside(i, *cmd), env=dict(os.environ, SUBNETRA_SOCK=str(sock)), stderr=sp.PIPE)
    processes[i] = p
    deadline = time.monotonic() + 5
    while not sock.exists():
        if p.poll() is not None:
            raise RuntimeError(p.stderr.read())
        assert time.monotonic() < deadline, i
        time.sleep(.01)
    commands = [' '.join(line.split()[1:]) for line in plan.splitlines() if line.startswith('ip ')]
    sp.run(['ip', '-n', ns(i), '-batch', '-'], input='\n'.join(commands)+'\n', text=True, check=True)
    assert before == ip(i, 'route', 'show', 'default')
    if i != 1:
        assert 'dev wan' in ip(i, 'route', 'get', '10.100.1.1')


def ping(i, dst, ok=True):
    result = sp.run(inside(i, 'ping', '-nc1', '-W1', dst), capture_output=True, timeout=4)
    assert result.returncode == (0 if ok else 1), (i, dst, result.stdout, result.stderr)


def ring():
    start_time = time.monotonic()
    while True:
        s = status()
        assert len(s['peers']) == 128
        if all(p['online'] and p['endpoint_known'] for p in s['peers']):
            break
        assert time.monotonic() - start_time < 22, 'idle recovery deadline'
        time.sleep(.1)
    elapsed = time.monotonic() - start_time
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        list(pool.map(lambda i: ping(i, f'10.70.0.{2+(i-1)%128}'), range(2, 130)))
    c = status()['counters']
    assert c['relay_packets'] - s['counters']['relay_packets'] == 256
    print(f'128/128 ring round trips, 256 relays; all learned within {elapsed:.2f}s, scan drops={c["drop_udp_scan_budget"]}')


def simultaneous_restart():
    # Release all sites together against an empty endpoint table. A first
    # datagram can precede the destination's first contact. Retry at 1 Hz.
    ready = threading.Barrier(129, timeout=15)

    def contact(i):
        ready.wait()
        addr = f'10.70.0.{2+(i-1)%128}'
        for _ in range(4):
            p = sp.run(inside(i, 'ping', '-nc1', '-W1', addr), capture_output=True, timeout=3)
            if p.returncode == 0:
                return time.monotonic()
            assert p.returncode == 1, p.stderr
        raise AssertionError(f'site {i} did not recover')

    with concurrent.futures.ThreadPoolExecutor(128) as pool:
        tasks = [pool.submit(contact, i) for i in range(2, 130)]
        start(1, hub)
        t0 = time.monotonic()
        ready.wait()
        completed = sorted(t.result() - t0 for t in tasks)
    drops = status()['counters']['drop_udp_scan_budget']
    print(f'128 simultaneous arrivals: p95={completed[121]:.2f}s max={completed[-1]:.2f}s scan drops={drops}')
    assert completed[121] <= 3


def tcp(src, dst, src_ip, dst_ip):
    server = '''import socket,sys
with socket.socket() as s:
    s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
    s.bind((sys.argv[1],31900)); s.listen(); s.settimeout(5); print('ready',flush=True)
    c,addr=s.accept(); assert addr[0]==sys.argv[2],addr
    with c:
        c.settimeout(4)
        assert c.makefile('rb').read(65536)==b'a'*65536
        c.sendall(b'b'*65536)
'''
    client = '''import socket,sys
with socket.create_connection((sys.argv[1],31900),timeout=4) as c:
    c.sendall(b'a'*65536)
    assert c.makefile('rb').read(65536)==b'b'*65536
'''
    with sp.Popen(inside(dst, 'python3', '-c', server, dst_ip, src_ip), stdout=sp.PIPE) as p:
        assert p.stdout.readline() == b'ready\n'
        run(*inside(src, 'python3', '-c', client, dst_ip))
        assert p.wait(timeout=6) == 0


def compatibility():
    # Both swap orders, with explicit seeds for the oldest hub.
    data = [json.loads(cfg(i).read_text()) for i in range(1, 4)]
    data[0]['peers'] = data[0]['peers'][:2]
    for peer in data[0]['peers']:
        peer['endpoint'] = f"10.100.1.{peer['id']}:18020"
    for masked in [False, True]:
        for i, node in enumerate(data, 1):
            cfg(i).write_text(json.dumps(dict(node, obfuscate=masked)))
        for old in [v09, v10]:
            for a, b in [(old, small), (hub, old)]:
                start(1, a)
                start(2, b)
                start(3, small)
                ping(2, '10.70.0.3')
                ping(3, '10.70.0.2')
                assert len(status()['peers']) == 2
                for i in [1, 2, 3]:
                    stop(i)
    print('Both hub/spoke upgrade orders against v0.9.0 and v0.10.0 in both header modes OK')


def exercise():
    generate(inventory)
    original = [cfg(i).read_bytes() for i in range(1, 130)]
    state = (mesh/'.provisioning.json').read_bytes()
    generate(dict(inventory, spokes=names + ['overflow']), valid=False)
    for bad in [dict(exports, noc=['10.88.0.0/24']),
                {'east': [f'10.89.{i}.0/24' for i in range(9)]},
                {'east': ['10.90.0.0/16'], 'west': ['10.90.0.0/24']},
                {'east': ['10.100.1.0/24']}, {'east': ['10.70.0.0/16']},
                {'missing': ['10.99.0.0/24']}, {'west': ['0.0.0.0/0']}]:
        generate(dict(inventory, routing=dict(exports=bad, lan_groups=[])), valid=False)
    assert state == (mesh/'.provisioning.json').read_bytes()
    assert original == [cfg(i).read_bytes() for i in range(1, 130)]
    print('Rejected peer 129, export 129, ninth site LAN, conflicts, unknown owner and /0; files unchanged')
    dense = {name: [f'172.{16+k}.{i}.0/24' for k in range(8)]
             for i, name in enumerate(names[1:17])}
    generate(dict(inventory, routing=dict(exports=dense, lan_groups=[names])))
    assert len(json.loads(cfg(3).read_text())['local_routes']) == 9
    assert len(json.loads(cfg(2).read_text())['remote_routes']) == 129
    for i in range(1, 130):
        run(hub/'tools/config-lint', cfg(i))
        run((hub if i == 1 else small)/'bin/subnetrad', '--check', '--config', cfg(i), stderr=sp.STDOUT)
    generate(inventory)
    assert original == [cfg(i).read_bytes() for i in range(1, 130)]
    topology()
    compatibility()
    generate(inventory)
    start(1, hub)
    for i in range(2, 130):
        start(i, v09 if i % 2 == 0 else v10)
    ring()
    start(1, hub)
    ring()
    legacy = json.loads(control('status', '--json', binary=v10))['peers']
    assert len(legacy) == 128 and all('rx_packets' not in p for p in legacy)
    peers = json.loads(control('status', '--json', '--traffic'))['peers']
    assert [p['id'] for p in peers] == [p['id'] for p in legacy]
    assert all(p['rx_packets'] and p['tx_packets'] for p in peers)
    print('128-peer legacy status and extended per-peer traffic OK')
    simultaneous_restart()
    work.chmod(0o711)
    try:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        os.seteuid(65534)
        try:
            s.sendto(b'status', str(work/'s1'))
            raise AssertionError('non-owner control access')
        except PermissionError:
            pass
    finally:
        os.seteuid(0)
        s.close()
        work.chmod(0o700)

    routing = dict(exports=exports, lan_groups=groups)
    routed = dict(inventory, routing=routing)
    generate(routed)
    assert cfg(5).read_bytes() == original[4]
    for old in [v09, v10]:
        for i in [1, 2, 3]:
            r = sp.run([old/'bin/subnetrad', '--check', '--config', cfg(i)], capture_output=True)
            assert r.returncode and b'InvalidRole' in r.stderr, r.stderr
    start(1, hub)
    for i in range(2, 130):
        if i != 5:
            start(i, small)
    ring()
    assert sum(len(p.get('lan_sources', [])) for p in status()['peers']) == 128
    dump = control('policy', 'show')
    assert len(dump.splitlines()) == 256
    assert 'saved 256' in control('save') and (work/'s1.policy').read_text() == dump
    latency = []
    for _ in range(20):
        t0 = time.monotonic()
        assert len(status()['peers']) == 128
        latency.append((time.monotonic()-t0)*1000)
    print(f'128-peer status including netns exec, CLI and JSON parse: p95={sorted(latency)[18]:.2f}ms')
    # Keep the immutable lookup index across both RCU swaps. A tie with an
    # existing /32 still takes the original rule. Saturation leaves it intact.
    for i in range(113):
        dst = '10.70.0.2/32' if i == 0 else f'10.99.0.{i}/32'
        control('policy', 'add', '--src', '0.0.0.0/0', '--dst', dst, '--action', 'drop')
    full = control('policy', 'show')
    assert full.startswith(dump) and len(full.splitlines()) == 368
    assert '10.99.0.112/32' not in full
    assert 'saved 368' in control('save') and (work/'s1.policy').read_text() == full
    tcp(2, 203, '10.70.0.2', '192.168.10.2')
    ping(2, '172.16.10.1')
    ping(2, '192.168.20.2')
    print('128 exports, 256 derived + 112 live rules, save, mixed management and NOC → both LANs OK')

    # Check the hub independently: leave both spokes with the granted routes
    # while revoking permission on the hub alone.
    grant = copy.deepcopy(routed)
    grant['routing']['lan_groups'].append(['east', 'west'])
    generate(grant)
    start(3, small)
    start(4, small)
    ping(3, '10.70.0.2')
    ping(4, '10.70.0.2')
    ping(203, '192.168.20.2', False)
    assert status()['counters']['drop_udp_drop_rule'] > 0
    start(1, hub)
    ring()
    tcp(203, 204, '192.168.10.2', '192.168.20.2')
    tcp(204, 203, '192.168.20.2', '192.168.10.2')
    generate(routed)
    start(1, hub)
    ring()
    ping(203, '192.168.20.2', False)
    assert status()['counters']['drop_udp_drop_rule'] > 0
    print('LAN grant, bidirectional TCP with original IP, hub-only revocation OK')
    generate(inventory)
    assert [cfg(i).read_bytes() for i in range(1, 130)] == original
    start(1, hub)
    for i in range(2, 130):
        start(i, v10)
    ring()
    print('128-site rollback to original files and legacy spokes OK')


os.umask(0o077)
with tempfile.TemporaryDirectory() as directory:
    work = Path(directory)
    mesh = work/'mesh'
    try:
        exercise()
    finally:
        for p in processes.values():
            p.terminate()
        for p in processes.values():
            p.wait(timeout=5)
        for name in reversed(namespaces):
            run('ip', 'netns', 'del', name)
