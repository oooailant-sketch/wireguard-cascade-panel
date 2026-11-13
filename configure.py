"""Run only by the installer on A. No service or live firewall mutation."""
import ipaddress, json, os, pathlib, re, subprocess, sys, time

def atomic(path, content, mode=0o600):
    path=pathlib.Path(path)
    temporary=path.with_name(path.name+'.wgpanel-new')
    fd=os.open(temporary,os.O_WRONLY|os.O_CREAT|os.O_TRUNC,mode)
    os.fchmod(fd,mode)
    with os.fdopen(fd,'w') as f:
        f.write(content)
        f.flush();os.fsync(f.fileno())
    os.replace(temporary,path)

def detect(version):
    override=os.environ.get('PUBLIC_IPV'+str(version),'')
    if override:
        address=ipaddress.ip_address(override)
        if address.version!=version or not address.is_global:
            raise ValueError('Invalid PUBLIC_IPV'+str(version))
        return str(address)
    urls=['https://api.ipify.org','https://ipv4.icanhazip.com'] if version==4 else ['https://api6.ipify.org','https://ipv6.icanhazip.com']
    for url in urls:
        r=subprocess.run(['curl','--noproxy','*','-'+str(version),'-fsS','--connect-timeout','5','--max-time','10',url],capture_output=True,text=True)
        try:
            a=ipaddress.ip_address(r.stdout.strip())
            if r.returncode==0 and a.version==version and a.is_global:
                return str(a)
        except ValueError:
            pass
    return None

def net_values(element):
    if isinstance(element,str):
        return [str(ipaddress.IPv4Network(element,strict=False))]
    if isinstance(element,dict) and 'prefix' in element:
        p=element['prefix']; return [str(ipaddress.IPv4Network(str(p['addr'])+'/'+str(p['len']),strict=False))]
    if isinstance(element,dict) and 'range' in element:
        a,b=map(ipaddress.IPv4Address,element['range'])
        return list(map(str,ipaddress.summarize_address_range(a,b)))
    raise ValueError('Unsupported ru_extra element; refusing to overwrite it')

def main():
    directory=pathlib.Path('/etc/wgpanel');directory.mkdir(mode=0o700,exist_ok=True);directory.chmod(0o700)
    ipv4,ipv6=detect(4),detect(6)
    print('Public IPv4:',ipv4 or 'not detected')
    print('Public IPv6:',ipv6 or 'not detected (not proof that none is assigned)')
    if not ipv4 and not ipv6:
        raise RuntimeError('Public IP detection failed. Set PUBLIC_IPV4 or PUBLIC_IPV6 explicitly.')
    atomic(directory/'server-addresses.json',json.dumps({'ipv4':ipv4,'ipv6':ipv6},indent=2)+'\n')
    settings=directory/'settings.json'
    s=json.loads(settings.read_text()) if settings.exists() else {}
    if not isinstance(s,dict): raise ValueError('Invalid settings.json')
    if s.get('endpoint') in (None,'','A_IP:51820'):
        wg=pathlib.Path('/etc/wireguard/wg0.conf').read_text()
        interface=wg.split('[Peer]',1)[0]
        port=re.search(r'^\s*ListenPort\s*=\s*(\d+)\s*$',interface,re.M)
        if not port: raise ValueError('No explicit ListenPort in wg0.conf')
        s.update(endpoint=(ipv4 if ipv4 else '['+ipv6+']')+':'+port[1])
    s.setdefault('dns','1.1.1.1');s.setdefault('mtu','1420')
    atomic(settings,json.dumps(s,indent=2)+'\n')

    # Preserve live exclusions. No flush ruleset, no reload, no replacement of other tables.
    r=subprocess.run(['nft','-j','list','set','ip','router','ru_extra'],check=True,capture_output=True,text=True)
    sets=[x['set'] for x in json.loads(r.stdout)['nftables'] if 'set' in x]
    if len(sets)!=1: raise ValueError('Expected one ru_extra set')
    networks=[]
    for element in sets[0].get('elem',[]): networks.extend(net_values(element))
    networks=list(map(str,ipaddress.collapse_addresses(map(ipaddress.IPv4Network,networks))))
    config=pathlib.Path('/etc/nftables.conf');original=config.read_text()
    include='include "/etc/nftables.d/ru_extra.nft"'
    match=re.search(r'(set\s+ru_extra\s*\{.*?elements\s*=\s*)(\{[^}]*\}|\$EXTRA)',original,re.S)
    if not match: raise ValueError('Cannot locate ru_extra elements; no firewall config changed')
    updated=original[:match.start()]+match[1]+'$EXTRA'+original[match.end():]
    if include not in updated:
        anchor='include "/etc/nftables.d/ru4.nft"'
        if anchor not in updated: raise ValueError('ru4 include missing')
        updated=updated.replace(anchor,anchor+'\n'+include,1)
    extra=pathlib.Path('/etc/nftables.d/ru_extra.nft')
    backup=extra.read_bytes() if extra.exists() else None
    stamp=time.strftime('%Y%m%d-%H%M%S')+'-'+str(os.getpid())
    atomic(str(config)+'.bak-wgpanel-'+stamp,original)
    if backup is not None: atomic(str(extra)+'.bak-wgpanel-'+stamp,backup.decode())
    candidate=pathlib.Path('/etc/nftables.conf.wgpanel-check')
    try:
        atomic(extra,'define EXTRA = { '+(', '.join(networks) or '192.0.2.1/32')+' }\n',0o644)
        atomic(candidate,updated)
        subprocess.run(['nft','-c','-f',str(candidate)],check=True)
        atomic(config,updated)
    except Exception:
        if backup is None: extra.unlink(missing_ok=True)
        else: atomic(extra,backup.decode(),0o644)
        raise
    finally:
        candidate.unlink(missing_ok=True)
    atomic(directory/'ru_extra.json',json.dumps(networks)+'\n')
    print('Existing ru_extra preserved; config checked; live firewall not reloaded.')
    print('Client Endpoint:',s['endpoint'])

if __name__=='__main__': main()
