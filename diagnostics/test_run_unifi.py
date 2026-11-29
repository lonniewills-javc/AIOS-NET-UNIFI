"""Protected launcher profiles, with synthetic credentials and no network calls."""
import contextlib
import io
import json
import os
from pathlib import Path
import unittest
from unittest.mock import patch

import run_unifi


class LauncherTests(unittest.TestCase):
    def config(self, **extra):
        return {
            'keyFile': '/protected/example-api-key',
            'apiBase': 'https://controller.example/proxy/network/integration/v1',
            **extra,
        }

    def launch(self, config, key='synthetic-test-key'):
        with patch.object(Path, 'read_text', side_effect=[json.dumps(config), key]), \
                patch('unifi_diagnostics.main', return_value=23) as main:
            result = run_unifi.run()
        return result, main

    def test_absent_or_null_ca_uses_public_trust_and_clears_inherited_ca(self):
        for extra in ({}, {'caFile': None}):
            with self.subTest(extra=extra), patch.dict(os.environ, {
                'UNIFI_CA_FILE': '/inherited/private-ca.pem',
                'UNIFI_PRIVATE_CA_COMPAT': '1',
            }):
                result, main = self.launch(self.config(**extra))
                self.assertEqual(result, 23)
                main.assert_called_once_with()
                self.assertNotIn('UNIFI_CA_FILE', os.environ)
                self.assertEqual(os.environ['UNIFI_PRIVATE_CA_COMPAT'], '0')
                self.assertEqual(os.environ['UNIFI_API_KEY'], 'synthetic-test-key')
                self.assertEqual(os.environ['UNIFI_API_BASE'], self.config()['apiBase'])

    def test_explicit_private_ca_and_compatibility_are_preserved(self):
        for compat in (False, True):
            with self.subTest(compat=compat), patch.dict(os.environ, {
                'UNIFI_CA_FILE': '/inherited/other-ca.pem',
                'UNIFI_PRIVATE_CA_COMPAT': '1' if not compat else '0',
            }):
                result, main = self.launch(self.config(
                    caFile='/protected/example-ca.pem',
                    privateCaCompatibility=compat,
                ))
                self.assertEqual(result, 23)
                main.assert_called_once_with()
                self.assertEqual(os.environ['UNIFI_CA_FILE'], '/protected/example-ca.pem')
                self.assertEqual(os.environ['UNIFI_PRIVATE_CA_COMPAT'], '1' if compat else '0')

    def test_invalid_ca_is_rejected_without_disclosing_credential(self):
        secret = 'synthetic-credential-must-not-appear'
        for ca_file in ('', {'private': secret}, 123):
            stderr = io.StringIO()
            stdout = io.StringIO()
            with self.subTest(ca_file=type(ca_file).__name__), patch.dict(os.environ), \
                    contextlib.redirect_stderr(stderr), contextlib.redirect_stdout(stdout):
                result, main = self.launch(self.config(caFile=ca_file), key=secret)
            self.assertEqual(result, 1)
            main.assert_not_called()
            self.assertEqual(stdout.getvalue(), '')
            self.assertNotIn(secret, stderr.getvalue())
            self.assertEqual(json.loads(stderr.getvalue()), {
                'ready': False,
                'error': 'Protected UniFi credential/configuration is not ready',
            })

    def test_file_error_does_not_disclose_exception_details(self):
        secret = 'synthetic-path-must-not-appear'
        stderr = io.StringIO()
        with patch.object(Path, 'read_text', side_effect=OSError(secret)), \
                patch('unifi_diagnostics.main') as main, \
                contextlib.redirect_stderr(stderr):
            result = run_unifi.run()
        self.assertEqual(result, 1)
        main.assert_not_called()
        self.assertNotIn(secret, stderr.getvalue())
        self.assertFalse(json.loads(stderr.getvalue())['ready'])


if __name__ == '__main__':
    unittest.main()
