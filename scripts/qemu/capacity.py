#!/usr/bin/env python3
"""Regression for admitting a new key into another region of a full private set."""
import argparse
import errno
import ipaddress
import os
import socket
import struct
import subprocess
import sys
import uuid
sys.path.insert(0, '/usr/local/lib/x4b-module-ci')
from ipset_netlink import IPSet, u32, HASHSIZE, MAXELEM, DATA, attributes
from ipset_options import create_options

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--type', choices=['hash:net24', 'cthash:ip,port'], required=True)
args = parser.parse_args()
namespace = 'km-cap-' + uuid.uuid4().hex[:8]
channel = None

def count(name):
    headers = [dict(attributes(value)) for message in channel.dump(name)
               for kind, value in message if kind == DATA
               and any(key == 24 for key, _ in attributes(value))]
    assert len(headers) == 1
    return struct.unpack('!I', headers[0][24])[0]

def entry(family, index):
    base = ipaddress.ip_address('198.18.0.1' if family == 4 else 'fd74::1')
    result = dict(value=str(ipaddress.ip_address(int(base) + index)))
    if args.type == 'hash:net24':
        result['cidr'] = 32 if family == 4 else 128
    else:
        result['port'] = 42000
    return result

assert os.geteuid() == 0
subprocess.run(['ip', 'netns', 'add', namespace], check=True)
try:
    channel = IPSet(namespace)
    for family in (4, 6):
        name = 'private_capacity_v' + str(family)
        channel.create(name, args.type, family,
                       revision=7 if args.type == 'hash:net24' else 5,
                       options=create_options(args.type))
        if args.type == 'cthash:ip,port':
            try:
                channel.create('private_bad_init' + str(family), args.type, family,
                               revision=5, options=create_options(args.type) + u32(17, 0))
            except OSError as error:
                assert error.errno == 4097, error
            else:
                raise AssertionError('cthash must reject its unsupported initval attribute')
        members = [entry(family, index) for index in range(17)]
        for member in members:
            channel.add(name, **member)
        assert count(name) == 17
        # Several independent hashes exercise regions with spare local quota.
        for index in range(17, 49):
            try:
                channel.add(name, **entry(family, index))
            except OSError as error:
                assert error.errno == 4352, error
            else:
                raise AssertionError(f'{args.type} IPv{family}: maxelem=17 admitted '
                                     f'another unique member; dumped count={count(name)}')
        assert count(name) == 17
        assert all(channel.test(name, **member) for member in members)
        channel.delete(name, **members[0])
        assert count(name) == 16
        channel.add(name, **members[0])
        assert count(name) == 17
        channel.flush(name)
        assert count(name) == 0
        channel.add(name, **members[0])
        assert count(name) == 1 and channel.test(name, **members[0])
        print(f'PASS: {args.type} IPv{family} strict global capacity and recovery')
finally:
    try:
        if channel is not None:
            channel.close()
    finally:
        subprocess.run(['ip', 'netns', 'del', namespace], check=True)
