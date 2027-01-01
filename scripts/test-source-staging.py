#!/usr/bin/env python3
"""Exercise the actual dependency archive tasks, byte identity and cleanup.

Run in the CI controller image, which provides Ansible and PyYAML. No guest,
network, module load or source modification is involved.
"""
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import shutil
import shlex
import tarfile
import io
import re
import stat
import subprocess
import tempfile
import time
import yaml


def contents(root):
    result = {}
    for path in sorted(root.rglob('*')):
        name = str(path.relative_to(root))
        if path.is_symlink():
            result[name] = dict(link=os.readlink(path))
        elif path.is_file():
            result[name] = dict(sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
                                mode=stat.S_IMODE(path.stat().st_mode))
    return result


def verify_module_payload(setup, source_root):
    """Check actual tar output against source-local test commands, without SSH."""
    task = next(task for task in setup['tasks']
                if task.get('name') == 'copy module source to guest')
    arguments = shlex.split(task['shell'].split('|', 1)[0])
    assert arguments[:3] == ['tar', '-C', '/module-src']
    arguments[2] = str(source_root)
    run = subprocess.run(arguments, capture_output=True, timeout=15, check=True)
    assert len(run.stdout) < 16*2**20
    tests = yaml.safe_load((source_root/'scripts/qemu/cthash-local-test.yml').read_text())
    paths = set(re.findall(r'/tmp/ip-set-cthash-local-build/([^\s\"\']+)',
                           '\n'.join(task.get('command', '') for play in tests
                                     for task in play.get('tasks', []))))
    assert paths, 'No source-local command paths were classified'
    with tarfile.open(fileobj=io.BytesIO(run.stdout), mode='r:') as archive:
        members = {member.name: member for member in archive.getmembers()}
        for path in sorted(paths):
            if path not in members:
                raise AssertionError('Declared test file missing from module archive: '+path)
            assert members[path].isfile()
            assert archive.extractfile(members[path]).read() == (source_root/path).read_bytes()
    return dict(status='PASS', source_local_test_paths=sorted(paths),
                payload_bytes=len(run.stdout))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--ansible-playbook', default='ansible-playbook')
    parser.add_argument('--module-payload-only', action='store_true')
    parser.add_argument('--setup-playbook', type=Path)
    args = parser.parse_args()
    source_root = Path(__file__).resolve().parents[1]
    source = args.setup_playbook or source_root/'scripts/qemu/cthash-local-setup.yml'
    canonical = yaml.safe_load(source.read_text())[0]
    module_payload = verify_module_payload(canonical, source_root)
    if args.module_payload_only:
        print(json.dumps(module_payload));return
    executable = shutil.which(args.ansible_playbook)
    if not executable:
        raise RuntimeError('Ansible controller tools are required')
    stages = [task for task in canonical['tasks']
              if task.get('name') == 'Stage the exact ipset dependency snapshot']
    if len(stages) != 1:
        raise RuntimeError('Expected one canonical dependency staging task')
    original_archives = set(Path('/tmp').glob('cthash-ipset-source-*.tar'))
    with tempfile.TemporaryDirectory(prefix='cthash-source-staging-', dir='/tmp') as temporary:
        root = Path(temporary)
        dependency = root / 'source with spaces';dependency.mkdir()
        (dependency / 'configure.ac').write_text('controlled fixture\n')
        for index in range(395):
            file = dependency / 'nested' / str(index % 7) / ('source-'+str(index))
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_bytes(bytes([index % 256]) * (index + 1))
        (dependency / '.hidden-input').write_text('hidden source input\n')
        executable_fixture = dependency / 'configure';executable_fixture.write_text('#!/bin/sh\nexit 0\n');executable_fixture.chmod(0o755)
        (dependency / 'configure-link').symlink_to('configure')
        expected = contents(dependency)
        results = []
        for name in ['positive', 'archive-failure', 'extract-failure', 'absent-local-source']:
            output = root / (name+' guest directory')
            variables = dict(x4b_ipset_source_dir=str(dependency), ipset_dir=str(output),
                             local_ipset_source=dict(stat=dict(exists=name != 'absent-local-source')),
                             ansible_python_interpreter=shutil.which('python3'))
            if name == 'archive-failure':
                variables['x4b_ipset_source_dir'] = str(root / 'missing-after-stat')
            elif name == 'extract-failure':
                output.write_text('A directory cannot replace this file')
            play = [dict(hosts='localhost', gather_facts=False, connection='local',
                         vars=variables, tasks=copy.deepcopy(stages))]
            file = root / (name+'.yml');file.write_text(yaml.safe_dump(play, sort_keys=False))
            environment = dict(os.environ, ANSIBLE_LOCAL_TEMP=str(root/'ansible-local'),
                               ANSIBLE_REMOTE_TEMP=str(root/'ansible-remote'),
                               ANSIBLE_RETRY_FILES_ENABLED='False', ANSIBLE_NOCOLOR='1')
            started = time.monotonic()
            run = subprocess.run([executable, '-i', 'localhost,', '-c', 'local', str(file)],
                                 env=environment, text=True, capture_output=True, timeout=90)
            (root/(name+'.log')).write_text(run.stdout+run.stderr)
            should_fail = name in ['archive-failure', 'extract-failure']
            if (run.returncode != 0) != should_fail:
                raise AssertionError(name+': unexpected Ansible result: '+run.stdout+run.stderr)
            if name == 'positive':
                assert contents(output) == expected, 'Source bytes, modes or symlinks changed'
            if name == 'absent-local-source':
                assert not output.exists(), 'Optional local-source branch was not skipped'
            assert set(Path('/tmp').glob('cthash-ipset-source-*.tar')) == original_archives, 'Controller source archive leaked'
            results.append(dict(case=name, status='PASS', seconds=time.monotonic()-started,
                                ansible_exit=run.returncode, source_entries=len(expected),
                                archive_cleanup='PASS'))
        print(json.dumps(dict(status='PASS_HOST_TRANSPORT_ONLY', module_payload=module_payload, cases=results,
                              scope='Actual source-local Ansible archive tasks and failure cleanup; remote7.4 timing and module behaviour remain separate.')))


if __name__ == '__main__':
    main()
