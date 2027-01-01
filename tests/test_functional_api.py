#!/usr/bin/env python3
"""Check the real packet fixture against the pinned shared IPSet lifecycle API."""
import argparse
import ast
import importlib.util
from pathlib import Path
from types import SimpleNamespace
import unittest


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--helper', type=Path, required=True)
    parser.add_argument('--fixture', type=Path,
                        default=Path(__file__).resolve().parents[1]/'scripts/qemu/functional.py')
    args = parser.parse_args()
    spec = importlib.util.spec_from_file_location('pinned_ipset_netlink', args.helper)
    module = importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    tree = ast.parse(args.fixture.read_text())

    class FixtureAPI(unittest.TestCase):
        def test_actual_fixture_calls_are_supported_by_shared_helper(self):
            owners = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
                    if isinstance(node.value.func, ast.Name) and node.value.func.id == 'IPSet':
                        owners.update(target.id for target in node.targets if isinstance(target, ast.Name))
            self.assertTrue(owners, 'No actual IPSet owner was discovered')
            methods = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                    if isinstance(node.func.value, ast.Name) and node.func.value.id in owners:
                        methods.add(node.func.attr)
            self.assertTrue(methods)
            for name in sorted(methods):
                with self.subTest(method=name):
                    self.assertTrue(callable(getattr(module.IPSet, name, None)),
                                    'Fixture calls unsupported shared IPSet method: '+name)

        def test_real_owner_close_destroys_each_registered_set_once(self):
            owner = module.IPSet.__new__(module.IPSet)
            names = ['member4', 'dimensions4', 'member6', 'dimensions6']
            owner.names = names.copy();commands = [];closed = []
            owner.command = lambda command, name: commands.append((command, name))
            owner.sock = SimpleNamespace(close=lambda: closed.append(True))
            owner.close()
            self.assertEqual(commands, [(3, name) for name in reversed(names)])
            self.assertEqual(closed, [True])

    result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(FixtureAPI))
    raise SystemExit(not result.wasSuccessful())


if __name__ == '__main__':
    main()
