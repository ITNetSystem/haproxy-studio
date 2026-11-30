"""Reviewed, additive certificate attachment to an imported publication's TLS bind."""
import re
from pathlib import Path
from .services import bindings,overlaps
from .certificate_info import metadata
from .service_tls import Resolver,canonical


def attach(manager,base,model,names):
    if not isinstance(names,list) or len(names)>100 or any(not isinstance(n,str) for n in names):raise ValueError('Выберите сертификаты из хранилища.')
    if not names:return base,[]
    if not model.get('import_pool') or model.get('tls_mode')!='terminate':raise ValueError('Подключение сертификатов к существующему входу доступно для импортированной TLS-публикации.')
    acl=model.get('import_acl',{});port=acl.get('listener_port');host=acl.get('listener_address')
    targets=[b for s in bindings(base) if s['type']=='frontend' and s['name']==acl.get('frontend') for b in s['binds'] if b['lo']<=port<=b['hi'] and b['tls'] and overlaps(host,b['host'])]
    if len(targets)!=1:raise ValueError('TLS-вход не найден однозначно. Обновите сервис или проверьте bind в конфигурации.')
    bind=targets[0];resolver=Resolver(manager.engine,base.encode('utf-8','surrogateescape'));bound,issues=resolver.bind_files(bind)
    if issues:raise ValueError('Источники сертификатов входа нельзя безопасно разобрать: '+'; '.join(issues))
    known={canonical(Path(c['path'])) for c,_ in bound};paths=[]
    for name in dict.fromkeys(names):
        path=manager.certificate_path(name)
        info=metadata(manager.engine,path)
        if not info['readable'] or info['expired'] or info['not_yet_valid']:raise ValueError('Сертификат '+name+' не читается, истёк или ещё не действует.')
        if canonical(path) not in known:paths.append(str(path));known.add(canonical(path))
    if not paths:return base,[]
    lines=base.splitlines(True);line=lines[bind['index']]
    # Preserve trailing comments; append new crt options before them.
    comment=re.search(r'\s+#',line)
    if comment:
        before=line[:comment.start()].rstrip();after=line[comment.start():].rstrip('\r\n')
    else:before=line.rstrip('\r\n');after=''
    lines[bind['index']]=before+' '+ ' '.join('crt '+p for p in paths)+after+'\n'
    return ''.join(lines),['Подключить к общему TLS-входу '+acl['frontend']+' (порт '+str(port)+'): '+', '.join(p.rsplit('/',1)[-1] for p in paths)+'. Остальные сертификаты сохраняются. Изменение действует на все публикации этого входа.']
