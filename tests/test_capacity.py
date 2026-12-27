#!/usr/bin/env python3
"""Compile the production capacity counter/ceilings and check u32/parallel admission."""
import argparse
import os
from pathlib import Path
import re
import shlex
import subprocess
import tempfile

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--source', type=Path, default=Path(__file__).resolve().parents[1] / 'src/ip_set_hash_gen.h')
args = parser.parse_args()
text = args.source.read_text()
counter = re.findall(r'\b(atomic(?:64)?_t)\s+remaining;', text)[-1]
reserve = re.findall(r'\b(atomic(?:64)?_dec_if_positive)\(&[ht]->remaining\)', text)[-1]
ceilings = re.findall(r't->maxelem\s*=\s*(DIV_ROUND_UP(?:_ULL)?\([^;]+\));', text)[-2:]
assert len(ceilings) == 2
functions = []
for index, expression in enumerate(ceilings):
    expression = expression.replace('h->maxelem', 'maximum')
    expression = re.sub(r'ahash_numof_locks\((?:htable_bits|hbits)\)', 'locks', expression)
    functions.append(f'static u32 ceiling{index}(u32 maximum, u32 locks) {{ return {expression}; }}')

code = r'''
#include <assert.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
typedef uint32_t u32;
typedef _Atomic int32_t atomic_t;
typedef _Atomic int64_t atomic64_t;
#define DIV_ROUND_UP(n, d) (((n) + (d) - 1) / (d))
#define DIV_ROUND_UP_ULL(n, d) (((uint64_t)(n) + (d) - 1) / (d))
#define DEFINE_RESERVATION(name, type, scalar) \
static scalar name(type *value) { \
    scalar old = atomic_load(value); \
    for (;;) { \
        scalar next = old - 1; \
        if (next < 0) return next; \
        if (atomic_compare_exchange_weak(value, &old, next)) return next; \
    } \
}
DEFINE_RESERVATION(atomic_dec_if_positive, atomic_t, int32_t)
DEFINE_RESERVATION(atomic64_dec_if_positive, atomic64_t, int64_t)
''' + '\n'.join(functions) + f'\nstatic {counter} remaining;\n#define RESERVE {reserve}\n' + r'''
static void test_limits(void)
{
    const u32 limits[] = {1, 17, 2147483646U, 2147483647U, 2147483648U,
                          2147483649U, 4294967294U, 4294967295U};
    const u32 locks[] = {1, 2, 16, 2048, 8388608};
    for (unsigned i = 0; i < sizeof(limits)/sizeof(*limits); i++) {
        u32 maximum = limits[i];
        atomic_store(&remaining, maximum);
        assert((uint64_t)atomic_load(&remaining) == maximum);
        unsigned count = maximum < 32 ? maximum : 32;
        for (unsigned j = 0; j < count; j++)
            assert(RESERVE(&remaining) >= 0);
        assert((uint64_t)atomic_load(&remaining) == maximum - count);
        for (unsigned j = 0; j < count; j++) atomic_fetch_add(&remaining, 1);
        assert((uint64_t)atomic_load(&remaining) == maximum);
        for (unsigned j = 0; j < sizeof(locks)/sizeof(*locks); j++) {
            u32 expected = maximum / locks[j] + (maximum % locks[j] != 0);
            assert(ceiling0(maximum, locks[j]) == expected);
            assert(ceiling1(maximum, locks[j]) == expected);
        }
    }
    atomic_store(&remaining, 0);
    assert(RESERVE(&remaining) < 0);
    assert(atomic_load(&remaining) == 0);
}
static void *writer(void *unused)
{
    (void)unused;
    unsigned *admitted = calloc(1, sizeof(*admitted));
    assert(admitted);
    for (unsigned i = 0; i < 1024; i++)
        if (RESERVE(&remaining) >= 0) (*admitted)++;
    return admitted;
}
static void test_parallel_writers(void)
{
    pthread_t threads[8];
    unsigned total = 0;
    atomic_store(&remaining, 257);
    for (unsigned i = 0; i < 8; i++) assert(!pthread_create(&threads[i], NULL, writer, NULL));
    for (unsigned i = 0; i < 8; i++) {
        void *result;
        assert(!pthread_join(threads[i], &result));
        total += *(unsigned *)result;
        free(result);
    }
    assert(total == 257);
    assert(atomic_load(&remaining) == 0);
}
int main(void) { test_limits(); test_parallel_writers(); return 0; }
'''
with tempfile.TemporaryDirectory(prefix='x4b-private-ipset-u32-') as temporary:
    directory = Path(temporary)
    cc = shlex.split(os.environ.get('CC', 'cc'))
    subprocess.run(cc + ['-x', 'c', '-std=gnu11', '-O2', '-Wall', '-Wextra', '-Werror',
                         '-Wno-unused-function', '-fwrapv', '-pthread', '-o', 'check', '-'],
                   input=code, text=True, cwd=directory, check=True,
                   env={**os.environ, 'TMPDIR': str(directory)})
    subprocess.run([str(directory / 'check')], cwd=directory, check=True, timeout=10)
print('PASS: ipset full-u32 capacity, region ceilings and parallel reservations')
