#!/usr/bin/env python3
"""Compile production admission, copy and flush operations against resize interleavings."""
import argparse
import os
from pathlib import Path
import re
import shlex
import subprocess
import tempfile

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--source', type=Path)
args = parser.parse_args()
base = Path(__file__).resolve().parents[1]
if args.source:
    source = args.source
    if source.is_dir():
        source /= 'net/netfilter/ipset/ip_set_hash_gen.h'
    text = source.read_text()
elif (base / 'src/ip_set_hash_gen.h').exists():
    text = (base / 'src/ip_set_hash_gen.h').read_text()
else:
    patch = base.parent / 'linux-7.4/0093-linux-7.4-ipset-resize-capacity.patch'
    diff = patch.read_text().split('+++ b/net/netfilter/ipset/ip_set_hash_gen.h\n', 1)[1]
    text = ''.join(line[1:] for line in diff.splitlines(keepends=True)
                   if line.startswith((' ', '+')))

# The old shared replay flag bypassed admission on unrelated packet CPUs.
assert not re.search(r'\bh->(?:remaining|replaying)\b', text), 'Capacity must belong to the accessed table'
table = re.search(r'struct htable\s*\{([^}]+)\}', text)
assert table and re.search(r'atomic64_t\s+remaining;', table[1])
guards = re.findall(r'if\s*\((atomic64_dec_if_positive\(&t->remaining\) < 0)\)\s*goto set_full;', text)
assert len(guards) == 3, 'All three insertion paths must reserve capacity'
copy = re.search(r'if \(atomic64_dec_if_positive\(&t->remaining\) < 0\) \{\s*ret = -IPSET_ERR_HASH_FULL;\s*goto cleanup;\s*\}', text)
assert copy, 'An overfull migration snapshot must never be published'
flush = re.search(r'atomic64_add\(t->hregion\[r\].elements, &t->remaining\);\s*t->hregion\[r\].elements = 0;', text)
assert flush, 'Flush must refund each locked region, preserving concurrent admissions'
assert not re.search(r'mtype_flush\([^}]+atomic64_set\(', text, re.S)
assert len(re.findall(r'atomic64_set\(&t->remaining,', text)) == 2, 'Initialize both new-table paths'

code = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <pthread.h>
typedef _Atomic int64_t atomic64_t;
struct region { unsigned elements; };
struct htable { atomic64_t remaining; struct region hregion[2]; };
#define IPSET_ERR_HASH_FULL 4352
#define atomic64_add(n, p) atomic_fetch_add(p, n)
#define atomic64_inc(p) atomic_fetch_add(p, 1)
static int64_t atomic64_dec_if_positive(atomic64_t *value)
{
    int64_t old = atomic_load(value);
    for (;;) {
        if (old <= 0) return old - 1;
        if (atomic_compare_exchange_weak(value, &old, old - 1)) return old - 1;
    }
}
static bool admit(struct htable *t)
{
    if (ADMISSION) return false;
    return true;
}
static int copy_member(struct htable *t)
{
    int ret = 0;
    COPY
    return 0;
cleanup:
    return ret;
}
static void flush_region(struct htable *t, unsigned r)
{
    FLUSH
}
struct writer { struct htable *table; unsigned admitted; };
static void *write_many(void *arg)
{
    struct writer *writer = arg;
    for (unsigned i = 0; i < 4096; i++)
        writer->admitted += admit(writer->table);
    return NULL;
}
static void test_replay_and_packet_writers(void)
{
    for (unsigned round = 0; round < 32; round++) {
        struct htable next = { .remaining = 257 };
        struct writer writers[8] = {0};
        pthread_t threads[8];
        unsigned accepted = 0;
        for (unsigned i = 0; i < 8; i++) {
            writers[i].table = &next;
            assert(!pthread_create(&threads[i], NULL, write_many, &writers[i]));
        }
        /* Backlog ADDs, including prior EAGAIN, use the same admission path. */
        for (unsigned i = 0; i < 128; i++) accepted += admit(&next);
        for (unsigned i = 0; i < 8; i++) {
            assert(!pthread_join(threads[i], NULL));
            accepted += writers[i].admitted;
        }
        assert(accepted == 257 && atomic_load(&next.remaining) == 0);
    }
}
static void test_retiring_table_refunds(void)
{
    struct htable old = { .remaining = 0 }, next = { .remaining = 0 };
    for (unsigned i = 0; i < 17; i++) {
        atomic64_inc(&old.remaining);
        assert(!admit(&next));
    }
    assert(atomic_load(&old.remaining) == 17);
    assert(atomic_load(&next.remaining) == 0);
}
static void test_copy_capacity_and_abort(void)
{
    struct htable old = { .remaining = 0 }, next = { .remaining = 17 };
    for (unsigned i = 0; i < 17; i++) assert(!copy_member(&next));
    assert(copy_member(&next) == -IPSET_ERR_HASH_FULL);
    assert(atomic_load(&next.remaining) == 0);
    assert(atomic_load(&old.remaining) == 0);
    assert(!admit(&old));
}
static void test_flush_with_live_writer(void)
{
    struct htable table = { .remaining = 0, .hregion = {{8}, {9}} };
    flush_region(&table, 0);
    assert(admit(&table));
    table.hregion[0].elements++;
    flush_region(&table, 1);
    assert(table.hregion[0].elements == 1 && table.hregion[1].elements == 0);
    assert(atomic_load(&table.remaining) == 16);
    for (unsigned i = 0; i < 16; i++) assert(admit(&table));
    assert(!admit(&table));
}
int main(void)
{
    test_replay_and_packet_writers();
    test_retiring_table_refunds();
    test_copy_capacity_and_abort();
    test_flush_with_live_writer();
    return 0;
}
'''.replace('ADMISSION', guards[0]).replace('COPY', copy[0]).replace('FLUSH', flush[0])
with tempfile.TemporaryDirectory(prefix='x4b-ipset-resize-', dir=os.environ.get('TMPDIR', '/tmp')) as temporary:
    directory = Path(temporary)
    cc = shlex.split(os.environ.get('CC', 'cc'))
    subprocess.run(cc + ['-x', 'c', '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror',
                         '-fsanitize=undefined', '-fno-sanitize-recover=all', '-pthread', '-o', 'check', '-'],
                   input=code, text=True, cwd=directory, check=True)
    subprocess.run([str(directory / 'check')], cwd=directory, check=True, timeout=30)
print('PASS: resize replay/8 packet writers, old-table refunds, copy abort and concurrent flush accounting')
