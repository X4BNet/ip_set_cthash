#!/usr/bin/env python3
import concurrent.futures
import subprocess
import sys
import socket
import time
sys.path.insert(0, "/usr/local/lib/x4b-module-ci")
from fixture import Lab, expect, run, unload_module
from scapy.all import UDP, IP, IPv6
from ipset_netlink import IPSet, u32, HASHSIZE, MAXELEM, TIMEOUT

run("modprobe", "ip_set_cthash_ipport")
with Lab() as lab:
    sets = IPSet(lab.ns)
    try:
        for family, address in ((4, "192.0.2.2"), (6, "fd00:74::2")):
            name = f"cthash_ci{family}"
            sets.create(name, "cthash:ip,port", family, revision=5,
                        options=u32(HASHSIZE, 64) + u32(MAXELEM, 2048) + u32(TIMEOUT, 60))
            sets.add(name, address, port=42000)
            expect(sets.test(name, address, port=42000), f"IPv{family} UDP member")
            expect(not sets.test(name, address, port=42000, proto=socket.IPPROTO_TCP), f"IPv{family} protocol separates keys")
            lab.ipt("-t", "raw", "-A", "PREROUTING", "-p", "udp", "-m", "set", "--match-set", name, "src,src", "-j", "RETURN", family=family)
            lab.check(lab.packet(family), False, f"IPv{family} pre-conntrack safe miss", family)
            lab.ipt("-t", "raw", "-F", family=family)
            # Conntrack hooks are activated per namespace by a real consumer.
            # Keep that consumer separate from the set match so NOTRACK packets
            # still reach kadt and exercise its safe miss.
            lab.ipt('-t','mangle','-A','PREROUTING','-m','conntrack','--ctstate','NEW,ESTABLISHED',family=family)
            lab.ipt("-A", "INPUT", "-p", "udp", "-m", "set", "--match-set", name, "src,src", "-j", "RETURN", family=family)
            lab.check(lab.packet(family), True, f"IPv{family} original tuple packet match", family, chain="INPUT", table="filter")
            lab.check(lab.packet(family, sport=42001), False, f"IPv{family} original tuple miss", family, chain="INPUT", table="filter")
            sets.add(name,address,port=42000,proto=socket.IPPROTO_TCP)
            lab.ipt('-A','INPUT','-p','tcp','--syn','-m','set','--match-set',name,'src,src','-j','RETURN',family=family)
            lab.check(lab.packet(family,'tcp',flags='S'),True,f'IPv{family} TCP original tuple',family,chain='INPUT',table='filter',index=1)
            lab.check(lab.packet(family,'tcp',flags='S',sport=42001),False,f'IPv{family} TCP original tuple miss',family,chain='INPUT',table='filter',index=1)
            # Each dimension selects its original-tuple field independently.
            dimension_set = f'cthash_dims{family}'
            dimension_chain = f'CTHASH_DIMS{family}'
            destination = '192.0.2.1' if family == 4 else 'fd00:74::1'
            sets.create(dimension_set, 'cthash:ip,port', family, revision=5)
            lab.ipt('-t', 'mangle', '-N', dimension_chain, family=family)
            lab.ipt('-t', 'mangle', '-A', 'PREROUTING', '-p', 'udp',
                    '-j', dimension_chain, family=family)
            for ip_side in ('src', 'dst'):
                for port_side in ('src', 'dst'):
                    dimensions = ip_side + ',' + port_side
                    selected_address = address if ip_side == 'src' else destination
                    selected_port = 42000 if port_side == 'src' else 34000
                    sets.add(dimension_set, selected_address, port=selected_port)
                    lab.ipt('-t', 'mangle', '-A', dimension_chain, '-m', 'set',
                            '--match-set', dimension_set, dimensions, '-j', 'RETURN', family=family)
                    lab.check(lab.packet(family), True,
                              f'IPv{family} independent dimensions {dimensions}', family,
                              chain=dimension_chain, table='mangle', require_ingress=True)
                    sets.delete(dimension_set, selected_address, port=selected_port)
                    sets.add(dimension_set, selected_address, port=selected_port + 1)
                    lab.check(lab.packet(family), False,
                              f'IPv{family} independent dimensions wrong port {dimensions}', family,
                              chain=dimension_chain, table='mangle', require_ingress=True)
                    sets.delete(dimension_set, selected_address, port=selected_port + 1)
                    lab.ipt('-t', 'mangle', '-F', dimension_chain, family=family)
            lab.ipt('-t', 'mangle', '-D', 'PREROUTING', '-p', 'udp',
                    '-j', dimension_chain, family=family)
            lab.ipt('-t', 'mangle', '-X', dimension_chain, family=family)
            # The shared IPSet owner destroys this set once in its final close().
            lab.ipt("-t", "raw", "-A", "PREROUTING", "-p", "udp", "--sport", "42002", "-j", "CT", "--notrack", family=family)
            lab.check(lab.packet(family, sport=42002), False, f"IPv{family} explicit untracked safe miss", family, chain="INPUT", table="filter")
            # NAT and reply-direction matching still use the original tuple.
            router = 'fd00:74::1' if family == 6 else '192.0.2.1'
            virtual = 'fd00:74::99' if family == 6 else '192.0.2.99'
            original_dst = f'cthash_dst{family}'
            sets.create(original_dst, 'cthash:ip,port', family, revision=5)
            sets.add(original_dst, virtual, port=34000)
            lab.ipt('-t','nat','-A','PREROUTING','-p','udp','-d',virtual,'--dport','34000',
                    '-j','DNAT','--to-destination',router,family=family)
            for set_name, dimensions in ((name,'src,src'),(original_dst,'dst,dst')):
                lab.ipt('-A','OUTPUT','-p','udp','-m','set','--match-set',set_name,dimensions,family=family)
            code = """import socket,sys
s=socket.socket(int(sys.argv[1]),socket.SOCK_DGRAM);s.bind((sys.argv[2],34000));s.settimeout(15)
print('READY',flush=True);data,peer=s.recvfrom(4096);s.sendto(data,peer)
"""
            child=subprocess.Popen(['ip','netns','exec',lab.ns,'python3','-c',code,
                                    str(socket.AF_INET6 if family==6 else socket.AF_INET),router],
                                   stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
            lab.children.append(child)
            expect(child.stdout.readline().strip()=='READY', 'NAT echo receiver armed')
            packets=lab.capture(lambda: lab.send(lab.packet(family,dst=virtual)))
            output,errors=child.communicate(timeout=20)
            expect(child.returncode==0, 'NAT packet reached UDP application: '+errors)
            expect(all(lab.count('OUTPUT','filter',index,family)==1 for index in (0,1)),
                   f'IPv{family} reply matches original source and pre-NAT destination')
            network=IPv6 if family==6 else IP
            expect(any(UDP in packet and packet[UDP].sport==34000 and packet[network].src==virtual
                       for packet in packets), f'IPv{family} reply translated back to virtual address')
            lab.ipt('-t','nat','-F',family=family)
            def update(index):
                channel=IPSet(lab.ns)
                try:
                    for port in range(50000+index*16,50016+index*16):
                        channel.add(name,address,port=port)
                        expect(channel.test(name,address,port=port),f'concurrent member {port}')
                        channel.delete(name,address,port=port)
                finally: channel.close()
            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
                futures=[pool.submit(update,index) for index in range(4)]
                lab.send(lab.packet(family),count=64)
                for future in futures: future.result()
            expect(sets.test(name,address,port=42000),f'IPv{family} stable member survives concurrent updates')
            sets.add(name, address, port=43000, timeout=1)
            time.sleep(1.2)
            expect(not sets.test(name, address, port=43000), f"IPv{family} member expires")
            for port in range(44000, 44320):
                sets.add(name, address, port=port)
            expect(sets.test(name, address, port=44319), f"IPv{family} resize preserves members")
            expect(bool(sets.dump(name)), f"IPv{family} dump after resize")
            lab.ipt("-t", "raw", "-F", family=family)
            lab.ipt("-F", family=family)
    finally:
        for family in (4, 6):
            lab.ipt("-t", "raw", "-F", family=family)
            lab.ipt("-t", "nat", "-F", family=family)
            lab.ipt("-F", family=family)
        sets.close()

unload_module('ip_set_cthash_ipport')
run('modprobe', 'ip_set_cthash_ipport')
print('CTHASH_FUNCTIONAL_PASS clean unload and reload')
