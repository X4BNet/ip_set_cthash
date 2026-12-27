#!/usr/bin/env python3
"""Check actual fixture attributes against the module's registered create policy."""
import ast
from pathlib import Path
import re

root = Path(__file__).resolve().parents[1]
source = root / 'scripts/qemu/ipset_options.py'
functions = [node for node in ast.parse(source.read_text()).body
             if isinstance(node, ast.FunctionDef) and node.name == 'create_options']
assert len(functions) == 1
namespace = dict(u32=lambda kind, value: [(kind, value)], HASHSIZE=18, MAXELEM=19)
exec(compile(ast.Module(body=functions, type_ignores=[]), str(source), 'exec'), namespace)
factory = namespace['create_options']
net24 = (root / 'src/ip_set_net24.c').exists()
kind = 'hash:net24' if net24 else 'cthash:ip,port'
module = root / ('src/ip_set_net24.c' if net24 else 'src/ip_set_cthash_ipport.c')
policy = re.split(r'\.create_policy\s*=\s*{', module.read_text(), maxsplit=1)[1]
policy = policy.split('.adt_policy', 1)[0]
registered = set(re.findall(r'\[(IPSET_ATTR_[A-Z_]+)\]', policy))
names = {17: 'IPSET_ATTR_INITVAL', 18: 'IPSET_ATTR_HASHSIZE', 19: 'IPSET_ATTR_MAXELEM'}
for size in (64, 2048, 8192):
    for maximum in (1, 17, 2147483647, 2147483648, 4294967295):
        result = factory(kind, hashsize=size, maximum=maximum)
        assert dict(result)[18] == size and dict(result)[19] == maximum
        assert all(names[key] in registered for key, value in result)
if not net24:
    assert 17 not in dict(factory(kind))
    assert 'IPSET_ATTR_INITVAL' not in registered
    # The exact previously failing option must be rejected by this policy.
    assert not all(names[key] in registered for key, value in factory(kind) + [(17, 0)])
try:
    factory('unsupported:type')
except ValueError:
    pass
else:
    raise AssertionError('Unknown types must not receive unvalidated options')
print('PASS: fixture creation attributes match registered ' + kind + ' policy')
