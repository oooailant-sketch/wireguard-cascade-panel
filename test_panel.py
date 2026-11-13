import importlib.util, pathlib, types, tempfile, json, re
from unittest.mock import patch
root=pathlib.Path(__file__).resolve().parent
def module(name,file):
    s=importlib.util.spec_from_file_location(name,root/file);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
m=module('panel','wgpanel.py')
dump='wg0\tSECRET_PRIVATE\tPUBLIC\t51820\toff\nwg0\tPEER\tSECRET_PSK\t(none)\t10.10.0.2/32\t0\t0\t0\t0'
with patch.object(m,'sh',return_value=dump):
    s=m.safe_dump();assert 'SECRET' not in s;assert len(s.splitlines()[0].split('\t'))==5;assert len(s.splitlines()[1].split('\t'))==9
print('PASS: diagnostics redacts private keys and PSKs')
with patch.object(m.sp,'run',return_value=types.SimpleNamespace(returncode=1,stderr='failed',stdout='')):
    try:m.route('POST','/api/action',{'do':'restart_wg1'});raise AssertionError('failure swallowed')
    except RuntimeError:pass
print('PASS: failed system command propagates as API failure')
with tempfile.TemporaryDirectory() as td:
    m.ST=str(pathlib.Path(td)/'settings.json')
    for endpoint in ['1.1.1.1:51820','[2606:4700:4700::1111]:51820']:
        m.settings_set({'endpoint':endpoint,'dns':'1.1.1.1','mtu':'1420'})
    for endpoint in ['1.1.1.1:0','1.1.1.1:65536','[bad:ip]:51820']:
        try:m.settings_set({'endpoint':endpoint,'dns':'1.1.1.1','mtu':'1420'});raise AssertionError(endpoint)
        except ValueError:pass
    bad=pathlib.Path(td)/'bad.json';bad.write_text('{broken')
    try:m.jl(str(bad),{});raise AssertionError('corrupt database hidden')
    except json.JSONDecodeError:pass
    m.WG0=str(pathlib.Path(td)/'wg0.conf');pathlib.Path(m.WG0).write_text(m.MARK,encoding='utf-8');m.CL=str(pathlib.Path(td)/'missing.json')
    with patch.object(m,'sh',side_effect=AssertionError('must not execute wg')):
        try:m.add('test');raise AssertionError('missing database accepted')
        except ValueError:pass
print('PASS: endpoint validation and missing/corrupt database rejection')
c=module('configure','configure.py')
with patch.dict(c.os.environ,{},clear=True),patch.object(c.subprocess,'run',side_effect=lambda args,**kw:types.SimpleNamespace(returncode=0,stdout='1.1.1.1' if '-4' in args else '2606:4700:4700::1111')):
    assert c.detect(4)=='1.1.1.1';assert c.detect(6)=='2606:4700:4700::1111'
with patch.dict(c.os.environ,{},clear=True),patch.object(c.subprocess,'run',return_value=types.SimpleNamespace(returncode=1,stdout='')):
    assert c.detect(6) is None
assert c.net_values({'prefix':{'addr':'1.1.1.0','len':24}})==['1.1.1.0/24']
assert c.net_values({'range':['1.1.1.0','1.1.1.255']})==['1.1.1.0/24']
print('PASS: separate address detection, failure handling, nft prefix/range migration')
h=(root/'index.html').read_text(encoding='utf-8')
collector=re.search(r'<script type="text/plain" id="colsrc">(.*?)</script>',h,re.S)[1];compile(collector,'collector','exec')

for path in root.glob('*.py'):compile(path.read_text(encoding='utf-8'),str(path),'exec')
print('PASS: Python syntax including embedded collector')
