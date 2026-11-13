"""Local tests with fake network/system commands; no VPS changes."""
import base64
import importlib.util
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('server_b', Path(__file__).with_name('server_b.py'))
b = importlib.util.module_from_spec(spec)
spec.loader.exec_module(b)
KEY = base64.b64encode(bytes(range(32))).decode()


class InstallerTests(unittest.TestCase):
    def test_validation(self):
        self.assertEqual(b.public_key(KEY), KEY)
        for value in ('', 'bad', base64.b64encode(bytes(32)).decode()):
            with self.assertRaises(ValueError): b.public_key(value)
        for value in ('10.0.0.1', '::1', '1.1.1.1\naccept'):
            with self.assertRaises(ValueError): b.public_ip(value, 4)
        for value in ('0', '65536', '22\naccept'):
            with self.assertRaises(ValueError): b.port(value)
        with self.assertRaises(ValueError): b.firewall('1.1.1.1', 'eth0" accept', 22)
        rules = b.firewall('1.1.1.1', 'ens3', 2222)
        self.assertIn('tcp dport 2222 accept', rules)
        self.assertIn('ip saddr 1.1.1.1 accept', rules)
        self.assertNotIn('flush ruleset', rules)

    def scenario(self, failure=False, existing=False):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            state = root / 'etc/wg-cascade-b'
            original = root / 'etc/nftables.conf'
            original.parent.mkdir(parents=True)
            original.write_text('# original configuration\n')
            calls = []
            def mapped(value):
                value = Path(value)
                return value if value.is_relative_to(root) else root / value.as_posix().lstrip('/')
            def fake(args, check=True, data=None):
                calls.append(args)
                text, code = '', 0
                if args[:2] == ['systemctl', 'is-active']:
                    code = 1 if args[-1] not in ('nftables', 'wg-quick@wg1') or '--quiet' in args and len(args)==4 else 0
                if args[:2] == ['systemctl', 'is-enabled']: text='disabled\n'
                if args[:4] == ['nft', '-j', 'list', 'ruleset']:
                    text=json.dumps({'nftables':[{'table':{'name':'foreign'}}] if existing else []})
                if args[:3] == ['ip', '-j', 'address']: text='[]'
                if args[:5] == ['ip', '-j', '-4', 'route', 'show']: text='[]'
                if args[:5] == ['ip', '-j', '-4', 'route', 'get']: text='[{"dev":"ens3"}]'
                if args[:2] == ['sysctl', '-n']: text='0\n'
                if args[:2] in (['wg','genkey'], ['wg','genpsk'], ['wg','pubkey']): text=KEY+'\n'
                if failure and args == ['systemctl','start','wg-quick@wg1'] and check:
                    raise RuntimeError('simulated wg startup failure')
                return SimpleNamespace(stdout=text,stderr='',returncode=code)
            with patch.object(b,'Path',side_effect=mapped), patch.object(b,'STATE',state), patch.object(b,'run',side_effect=fake), patch.object(b,'detect',side_effect=lambda version:'8.8.8.8' if version==4 else None), patch.object(b.os,'geteuid',return_value=0,create=True), patch.object(b.os,'fchmod',create=True), patch.object(b.os,'umask'), patch('shutil.which',return_value=None), patch.dict(b.os.environ,{'A_PUBLIC_IPV4':'1.1.1.1','A_WG1_PUBLIC_KEY':KEY,'SSH_PORT':'2222'}):
                if failure or existing:
                    with self.assertRaises(RuntimeError): b.main()
                    self.assertEqual(original.read_text(),'# original configuration\n')
                    self.assertFalse((root/'etc/wireguard/wg1.conf').exists())
                    self.assertFalse((state/'manifest.json').exists())
                else:
                    b.main()
                    manifest=(state/'manifest.json').read_bytes()
                    wg=(root/'etc/wireguard/wg1.conf').read_bytes()
                    calls.clear()
                    b.main()
                    self.assertEqual(manifest,(state/'manifest.json').read_bytes())
                    self.assertEqual(wg,(root/'etc/wireguard/wg1.conf').read_bytes())
                    self.assertFalse(any('start' in c or 'genkey' in c for c in calls))
                    (root/'etc/wireguard/wg1.conf').write_text('manual change')
                    with self.assertRaises(RuntimeError): b.main()

    def test_install_and_rerun(self): self.scenario()
    def test_rollback_on_failed_start(self): self.scenario(failure=True)
    def test_refuse_existing_firewall(self): self.scenario(existing=True)


if __name__=='__main__': unittest.main()
