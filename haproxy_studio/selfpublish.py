"""Checked, local-only publication of Studio. No weakening of browser checks."""
import json
import os
from pathlib import Path
import tempfile
import shlex
from urllib.parse import urlsplit
from .core import Conflict
from .settings import studio_proxy_host

def generated_certificate_files(engine):
    settings=engine.settings
    directory=engine.state/('https-'+settings['bind'])
    files=(directory/'cert.pem',directory/'key.pem')
    if directory.is_symlink() or tuple(settings.get(k) for k in ('tls_cert','tls_key'))!=tuple(map(str,files)):
        return ()
    return files if all(p.is_file() and not p.is_symlink() for p in files) else ()

def managed_proxy_publication(engine):
    from .services import clean
    public=urlsplit(engine.settings['public_url'])
    if public.scheme!='https' or studio_proxy_host(engine.settings)!='127.0.0.1':
        return False
    try:
        _, models=clean(engine.snapshot()[0])
    except ValueError:
        return False
    return any(m['protocol']=='studio' and m['enabled'] and m['domain']==public.hostname
               and m['tls_mode']=='terminate'
               and m['port']==(public.port or 443) and m['path']==(engine.settings['base_path'] or '/')
               and len(m['backends'])==1 and m['backends'][0]['host']=='127.0.0.1'
               and local_target(engine.settings,m) and not m['upstream_tls']
               and not m['strip_prefix'] and not m['proxy_protocol'] and not m.get('host_override')
               for m in models)

def local_target(settings,model):
    servers=model.get('backends',[])
    if len(servers)!=1 or servers[0]['port']!=settings['port']:return False
    host=servers[0]['host'];bind=settings['bind']
    loopback=('localhost','127.0.0.1','::1')
    return (host==bind or host==studio_proxy_host(settings)
            or host in loopback and bind in loopback+('0.0.0.0','::'))

def prepare(engine,model,data):
    if model['protocol']!='studio':
        if local_target(engine.settings,model) and model.get('domain') and model['tls_mode']=='terminate' and 'https://'+model['domain']+(':'+str(model['port']) if model['port']!=443 else '')!=engine.settings['public_url']:raise ValueError('Обнаружена публикация самой панели с другим публичным адресом. Выберите тип «HAProxy Studio — эта панель», чтобы проверить base_path и смену public_url.')
        return None
    proxy_host=studio_proxy_host(engine.settings)
    if proxy_host is None:
        raise ValueError('Для публикации Studio через HAProxy укажите конкретный IPv4-адрес сетевого интерфейса в настройке bind панели. Studio сможет выделить 127.0.0.1 для локального HTTP.')
    base=engine.settings['base_path'] or '/'
    if model['path']!=base or model['strip_prefix'] or model['upstream_tls'] or model['proxy_protocol'] or model.get('host_override'):
        raise ValueError('Публикация Studio требует локальный HTTP, исходные Host и base_path и отключённый PROXY protocol.')
    if not local_target(engine.settings,model) or (
        engine.settings.get('tls_cert') and model['backends'][0]['host']!=proxy_host
    ):
        raise ValueError(f'Публикация этой Studio должна вести на локальный HTTP {proxy_host}:{engine.settings["port"]}.')
    origin='https://'+model['domain']+(':'+str(model['port']) if model['port']!=443 else '')
    if origin==engine.settings['public_url']:return None
    if not model['enabled']:raise ValueError('Включите публикацию Studio перед сменой публичного адреса.')
    if not data.get('update_public_url'):raise ValueError('Подтвердите смену public_url на '+origin+'. После применения войдите в панель по новому адресу.')
    path=engine.settings.get('_config_path')
    if not path or not Path(path).is_file():raise ValueError('Для смены public_url запустите Studio с STUDIO_CONFIG, указывающим на постоянный JSON-файл.')
    raw=Path(path).read_bytes();value=json.loads(raw)
    if value.get('public_url',engine.settings['public_url'])!=engine.settings['public_url']:raise Conflict('Настройки Studio изменены вне панели; перезапустите службу перед публикацией.')
    return dict(origin=origin,path=path,previous=raw)

def probe(engine):
    import http.client
    host=studio_proxy_host(engine.settings)
    for suffix in ('/api/health','/'):
        client=http.client.HTTPConnection(host,engine.settings['port'],timeout=3)
        try:
            client.request('GET',engine.settings['base_path']+suffix,headers={'Host':urlsplit(engine.settings['public_url']).netloc})
            response=client.getresponse();response.read(1024)
            if response.status!=200:raise ValueError('Локальный API или интерфейс Studio не прошёл проверку доступности.')
        finally:client.close()

def install(engine,change):
    probe(engine)
    path=Path(change['path'])
    if path.read_bytes()!=change['previous']:raise Conflict('Настройки Studio изменены после предварительного просмотра.')
    value=json.loads(change['previous']);value['public_url']=change['origin']
    fd,name=tempfile.mkstemp(prefix='.studio-settings-',dir=path.parent)
    try:
        with os.fdopen(fd,'wb') as stream:
            stream.write((json.dumps(value,ensure_ascii=False,indent=2)+'\n').encode());stream.flush();os.fsync(stream.fileno())
        info=path.stat();os.chmod(name,info.st_mode);os.chown(name,info.st_uid,info.st_gid);os.replace(name,path)
    finally:Path(name).unlink(missing_ok=True)
    engine.settings['public_url']=change['origin']

def protect_publication(engine,previous,candidate,files=None):
    """Reject removing the local Studio destination from an existing publication."""
    from .services import bindings
    from .importer import endpoint
    from .core import decode
    def published(raw):
        parsed=bindings(decode(raw));pools=set();refs=set();direct=False
        for section in parsed:
            for _,line in section['lines']:
                try:words=shlex.split(line,comments=True)
                except ValueError:continue
                if len(words)>1 and words[0] in ('use_backend','default_backend'):refs.add(words[1])
                if len(words)>2 and words[0]=='server':
                    try:host,port=endpoint(words[2])
                    except ValueError:continue
                    if local_target(engine.settings,dict(backends=[dict(host=host,port=port)])):
                        pools.add(section['name'])
                        if section['type']=='listen':direct=True
        return direct or bool(pools&refs)
    changes=files or {}
    before=previous;after=candidate
    for file in engine.config_files()[1:]:
        raw=file.read_bytes();before+=b'\n'+raw;after+=b'\n'+changes.get(str(file),raw)
    if published(before) and not published(after):
        raise ValueError('Новый конфиг удаляет публикацию самой HAProxy Studio. Применение остановлено, чтобы не потерять доступ к панели. Сохраните маршрут к локальной Studio на порту '+str(engine.settings['port'])+' и повторите проверку.')
