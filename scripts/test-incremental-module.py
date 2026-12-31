#!/usr/bin/env python3
"""Ensure the outer make rule lets Kbuild observe changed revision inputs."""
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent

class IncrementalBuildTests(unittest.TestCase):
    def test_every_request_reaches_kbuild(self):
        template = (ROOT / 'src/Makefile.in').read_text()
        module = re.search(r'^obj-m = (.+)\.o$', template, re.M)[1]
        with tempfile.TemporaryDirectory(prefix='module-incremental-', dir='/tmp') as temporary:
            root = Path(temporary)
            kernel = root / 'kernel'
            kernel.mkdir()
            (kernel / 'Makefile').write_text('modules:\n\t@echo delegated >> $(M)/calls\n\t@touch $(M)/' + module + '.ko\n')
            for layout in ['flat', 'nested/src']:
                source = root / layout
                source.mkdir(parents=True)
                substitutions = {'KVERSION':'fixture', 'KDIR':str(kernel), 'KOPTS':'',
                                 'IPTABLES_CFLAGS':'', 'IPTABLES_MODULES':'/unused', 'CARGS':'', 'DKMSINSTALL':''}
                rendered = re.sub(r'@([A-Z_]+)@', lambda match: substitutions[match[1]], template)
                (source / 'Makefile.in').write_text(template)
                (source / 'configure').touch()
                (source / 'Makefile').write_text(rendered)
                (source / (module + '.c')).touch()
                (source / 'version.sh').write_bytes((ROOT / 'src/version.sh').read_bytes())
                (source / 'version.sh').chmod(0o755)
                for index, revision in enumerate(['a'*40, 'a'*40, 'b'*40, None], 1):
                    stamp = source / '.module-version'
                    if revision is None:
                        stamp.unlink()
                    else:
                        stamp.write_text(revision + '\n')
                    result = subprocess.run(['make', '--no-print-directory', module + '.ko'],
                                            cwd=source, capture_output=True, text=True, timeout=10)
                    self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                    self.assertEqual(len((source / 'calls').read_text().splitlines()), index,
                                     'outer timestamp gate skipped Kbuild for ' + str(revision))

if __name__ == '__main__':
    unittest.main()
