"""AKAPU Orbit lab. Never activate a restored bot, network or DNS."""
from pathlib import Path
import base64, hashlib, io, json, os, secrets, sqlite3, sys, tarfile, tempfile
import threading, urllib.request, urllib.error, http.cookiejar
from contextlib import closing
from http.server import ThreadingHTTPServer

BASE = Path(__file__).resolve().parent
DIGEST = '3aa74c2eb815f1a7169876069363e440bb3126ee42daeaa99874c410257033b5'
PORT = 1990
ALLOW = {'recover.py', 'panel_security.py', 'bundle.py', 'restore_files.py',
         'admin_runtime.py', 'recovery.html', 'admin.css'}

def extract(dest):
    raw = (BASE/'install.sh').read_bytes().split(b'__AKAPU_PAYLOAD__\n', 1)[1]
    blob = base64.b64decode(raw)
    if hashlib.sha256(blob).hexdigest() != DIGEST:
        raise ValueError('Unexpected recovery build')
    with tarfile.open(fileobj=io.BytesIO(blob), mode='r:gz') as archive:
        for name in ALLOW:
            item = archive.getmember(name)
            if not item.isfile():
                raise ValueError(name)
            data = archive.extractfile(item).read()
            if name == 'panel_security.py':
                data = data.replace(b'import getpass', b'import getpass\nfrom contextlib import contextmanager')
                data = data.replace(b'def database():', b'@contextmanager\ndef database():')
                data = data.replace(b'    return db\n', b'    try:\n        with db:\n            yield db\n    finally:\n        db.close()\n')
            if name == 'bundle.py':
                old = b'members = {item.name: item for item in archive}'
                if data.count(old) != 2:
                    raise ValueError('Wrong bundle revision')
                data = data.replace(old, b"""members = {}
        for item in archive:
            if item.name in members or len(members) >= 50000:
                raise ValueError('Duplicate or excessive archive entries')
            if item.name == 'manifest.json' and item.size > 1048576:
                raise ValueError('Manifest too large')
            members[item.name] = item""")
            if name == 'restore_files.py':
                data = data.replace(b'import hashlib', b'import hashlib\nfrom contextlib import closing')
                data = data.replace(b"with sqlite3.connect(path.as_uri() + '?mode=ro', uri=True) as connection:", b"with closing(sqlite3.connect(path.as_uri() + '?mode=ro', uri=True)) as connection:")
            (dest/name).write_bytes(data)

def configure(root):
    root.mkdir(exist_ok=True, parents=True, mode=0o700)
    recover.ROOT = security.ROOT = root
    security.COOKIE = 'akapu_orbit_lab'
    recover.TOKEN = secrets.token_urlsafe(32)
    os.environ.pop('AKAPU_RECOVERY_LAB', None)

def server(port):
    class Handler(recover.Handler):
        def log_message(self, *args):
            pass
        def setup(self):
            super().setup()
            self.connection.settimeout(45)
        def local(self):
            if self.headers.get("Host") not in {f'{x}:{self.server.server_port}' for x in ('127.0.0.1','localhost','lab.akapu.localhost','lab.akapu.ru')}:
                self.reply(403, 'Неверный адрес стенда')
                return False
            return True
        def do_GET(self):
            if not self.local():
                return
            if self.path == '/demo':
                return self.reply(200,(BASE/'orbit.html').read_text(encoding='utf-8'),'text/html')
            if self.path in ('/admin.css','/api/state'):
                return super().do_GET()
            if self.path not in ('/', '/dashboard', '/orbit'):
                return self.reply(404, '')
            if not security.authenticated(self.headers.get('Cookie')):
                return self.reply(200,security.LOGIN_HTML,'text/html')
            if self.path != '/':
                return self.reply(303, '', headers={'Location':'/demo'})
            html = (Path(recover.__file__).parent/'recovery.html').read_text(encoding='utf-8')
            html = html.replace("const token = location.hash.slice(1) || sessionStorage.getItem('akapu-recovery-token') || '';", 'const token = '+json.dumps(recover.TOKEN)+';')
            html = html.replace('<main>', '<main><a href="/demo" style="color:#36f2bd">← Схема сети · демо</a>')
            html = html.replace('Восстановить из резервной копии','Пробное восстановление')
            html = html.replace('Восстановить и проверить','Проверить и восстановить файлы')
            html = html.replace('Запуск WireGuard и AmneziaWG, рукопожатие и ping','Отключена на стенде. Службы и DNS не изменяются.')
            html = html.replace('Проверка запуска','Активация').replace('id="retry"', 'style="display:none" id="retry"')
            html = html.replace('Рабочий бот до проверки не запускается.', 'На стенде запуск служб отключён.')
            html = html.replace('Публичный IPv4','Необязательно для стенда')
            html = '\n'.join(line for line in html.splitlines() if 'location.hostname' not in line)
            html = html.replace('#0b1018','#020c14').replace('#151d29','#091c27').replace('#53cce8','#36f2bd')
            return self.reply(200,html,'text/html')
        def do_POST(self):
            if not self.local():
                return
            if self.path not in ('/stage','/api/login'):
                return self.reply(403,'На стенде запуск служб отключён')
            try:
                return super().do_POST()
            except (TypeError, KeyError, AttributeError, IndexError, UnicodeError):
                return self.reply(400, 'Неверная структура архива')
    return ThreadingHTTPServer(('127.0.0.1',port), Handler)

def fixture(folder):
    import bundle
    def write_tar(out,items):
        with tarfile.open(out,'w:gz') as arc:
            for name,data in items.items():
                member=tarfile.TarInfo(name)
                member.size=len(data)
                arc.addfile(member,io.BytesIO(data))
    def db(table):
        path=folder/table
        with closing(sqlite3.connect(path)) as con:
            con.execute('CREATE TABLE '+table+' (id INTEGER PRIMARY KEY)')
            con.execute('INSERT INTO '+table+' VALUES (1)')
            con.commit()
        return path.read_bytes()
    bot=db('users')
    main={item:b'fixture' for item in bundle.REQUIRED_PRIMARY}
    main.update({'databases/bot.db':bot,'databases/wg-easy.db':db('interfaces_table')})
    awg={item:b'fixture' for item in bundle.REQUIRED_AWG}
    awg.update({'state.db':bot,'manifest.json':b'{}'})
    env=folder/'lab.env'
    env.write_bytes(b'LAB=1\n')
    write_tar(folder/'main.gz',main)
    write_tar(folder/'awg.gz',awg)
    backup=folder/'example.tar.gz'
    bundle.build(folder/'main.gz',folder/'awg.gz',env,backup,require_bot_key=False)
    return backup

def test(folder):
    import bundle
    configure(folder/'state')
    password=secrets.token_urlsafe(24)
    security.set_password(password)
    httpd=server(0)
    threading.Thread(target=httpd.serve_forever,daemon=True).start()
    url='http://127.0.0.1:'+str(httpd.server_port)
    client=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    def call(path,code=200,data=None,headers=None):
        req=urllib.request.Request(url+path, data, headers or {})
        try:
            res=client.open(req,timeout=12)
        except urllib.error.HTTPError as error:
            res=error
        with res:
            body=res.read()
            assert res.code==code,(path,res.code,body[:180])
            return body
    try:
        assert b'AKAPU' in call('/demo') and recover.TOKEN.encode() not in call('/')
        call('/api/state',401)
        call('/stage',401,b'bad')
        call('/api/login',403,b'{}',{'Origin':'https://example.invalid'})
        auth={'Content-Type':'application/json'}
        login=json.loads(call('/api/login',200,json.dumps({'password':password}).encode(),auth))
        assert login['csrf']==recover.TOKEN and recover.TOKEN.encode() in call('/')
        call('/stage',403,b'bad')
        call('/verify',403,b'')
        call('/api/admin',403,b'{}')
        h={'X-Recovery':recover.TOKEN}
        data=fixture(folder)
        call('/stage',400,b'broken',h)
        call('/stage',400,data.read_bytes(),dict(h,**{'X-Primary-IP':'not-an-ip'}))
        call('/stage',200,data.read_bytes(),h)
        record=json.loads(call('/api/state',headers=h))['installation']
        assert record['roles']==['primary','amnezia'] and record['services_started'] is False
        for p in ['primary/opt/vpn-bot/bot.db','primary/root/.wg-easy/wg-easy.db','amnezia/state.db']:
            with closing(sqlite3.connect(Path(record['folder'])/p)) as db:
                assert db.execute('pragma integrity_check').fetchone()==('ok',)
        with tarfile.open(folder/'bad.gz','w:gz') as out,tarfile.open(data) as arc:
            for m in arc:
                out.addfile(m,arc.extractfile(m))
            out.addfile(arc.getmember('manifest.json'),arc.extractfile('manifest.json'))
        call('/stage',400,(folder/'bad.gz').read_bytes(),h)
        assert json.loads(call('/api/state',headers=h))['installation']==record
        print('PASS HTTP login, CSRF, activation disabled, 2 roles, 3 SQLite DBs, invalid archive, duplicate manifest, last good receipt')
        if os.name=='posix' and os.environ.get('CHECK_AGE')=='1':
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
            from cryptography.hazmat.primitives import serialization as ser
            import subprocess
            key=Ed25519PrivateKey.generate()
            public=key.public_key().public_bytes(ser.Encoding.OpenSSH,ser.PublicFormat.OpenSSH)
            private=key.private_bytes(ser.Encoding.PEM,ser.PrivateFormat.OpenSSH,ser.NoEncryption())
            sealed=subprocess.check_output(['age','-r',public.decode(),str(data)])
            call('/stage',400,sealed,h)
            call('/stage',200,sealed,dict(h,**{'X-Identity':base64.b64encode(private).decode()}))
            print('PASS encrypted age fixture and missing key rejection')
    finally:
        httpd.shutdown()
        httpd.server_close()

if __name__=='__main__':
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix='orbit-') as tmp:
        folder=Path(tmp).resolve()
        extract(folder)
        sys.path.insert(0,str(folder))
        import recover, panel_security as security
        if sys.argv[1:]==['--test']:
            test(folder)
        elif sys.argv[1:]==['--example']:
            with (Path.cwd()/'akapu-example.tar.gz').open('xb') as f:
                f.write(fixture(folder).read_bytes())
        else:
            configure(Path.home()/'.akapu-orbit-lab')
            if sys.argv[1:]==['--init']:
                from getpass import getpass
                if (recover.ROOT/'security.db').exists():
                    raise SystemExit('Учётная запись уже создана')
                pw=getpass('Пароль стенда (12+ символов): ')
                if pw!=getpass('Повторите пароль: '):
                    raise SystemExit('Пароли различаются')
                security.set_password(pw)
            elif sys.argv[1:]:
                raise SystemExit('Use --init, --test, --example or no arguments')
            else:
                print('http://127.0.0.1:1990/demo',flush=True)
                server(PORT).serve_forever()

