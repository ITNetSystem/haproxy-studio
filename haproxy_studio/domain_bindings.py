"""Explicit publication domains, certificates and protocol membership.

Shared listener certificate inventories are never a source of domain membership.
"""
import copy
from .enterprise import names

MAIL = ('imaps', 'smtps', 'imap', 'submission')
WEB = ('https', 'exchange', 'websocket', 'rdwebproxy', 'studio')

def prepare(manager, value):
    if 'domain_bindings' not in value:return value
    data=copy.deepcopy(value)
    if data.get('import_pool') or data.get('protocol') not in WEB:
        raise ValueError('Таблица доменов доступна для веб-публикации с TLS на HAProxy.')
    rows=data['domain_bindings']
    if not isinstance(rows,list) or not 1<=len(rows)<=32:
        raise ValueError('Добавьте от 1 до 32 строк доменов.')
    allowed={'https',*MAIL} if data['protocol']=='exchange' else {'https'}
    result=[];seen=set()
    for row in rows:
        if not isinstance(row,dict):raise ValueError('Некорректная строка доменов.')
        domains=names(row.get('domains',[]))
        protocols=row.get('services',[])
        if not domains or not isinstance(protocols,list) or not protocols or any(not isinstance(p,str) or p not in allowed for p in protocols):
            raise ValueError('В каждой строке укажите домены и выберите службы.')
        if seen.intersection(domains):raise ValueError('Домен должен встречаться только в одной строке таблицы.')
        seen.update(domains)
        if len(seen)>32:raise ValueError('Не более 32 доменов на публикацию.')
        cert=row.get('certificate','')
        # STARTTLS certificates live on Exchange, not on this listener.
        if set(protocols)&{'https','imaps','smtps'}:
            manager.certificate_path(cert)
            if data.get('enabled',True):manager.certificate_check(dict(certificate=cert,certificates=[cert],domains=domains))
        elif cert:manager.certificate_path(cert)
        result.append(dict(domains=domains,certificate=cert,services=list(dict.fromkeys(protocols)),primary=row.get('primary') is True))
    primary=[r for r in result if r['primary']]
    if len(primary)!=1 or 'https' not in primary[0]['services']:
        raise ValueError('Выберите одну основную строку с HTTPS: её сертификат основной для этой публикации.')
    ordered=[primary[0]]+[r for r in result if not r['primary']]
    web=[r for r in ordered if 'https' in r['services']]
    domains=[d for r in web for d in r['domains']]
    data.update(domain_bindings=result,domain=domains[0],aliases=domains[1:],certificate=primary[0]['certificate'],certificates=list(dict.fromkeys(r['certificate'] for r in web)))
    return data

def mail_rows(manager, data, mail, old):
    """Apply protocol membership without inventing SNI for STARTTLS listeners."""
    if 'domain_bindings' not in data:return mail
    if mail is not None and (not isinstance(mail,list) or len(mail)>16 or any(not isinstance(r,dict) for r in mail)):raise ValueError('Некорректный список почтовых служб Exchange.')
    rows=copy.deepcopy(mail if mail is not None else list(old.values()))
    bindings=sorted(data['domain_bindings'],key=lambda r:not r['primary'])
    for kind in MAIL:
        domains=list(dict.fromkeys(d for r in bindings if kind in r['services'] for d in r['domains']))
        certs=list(dict.fromkeys(r['certificate'] for r in bindings if kind in r['services'] and r['certificate']))
        matches=[r for r in rows if (r.get('classification',{}).get('id') or r.get('protocol'))==kind]
        if domains and not matches:
            port=dict(imaps=993,smtps=465,imap=143,submission=587)[kind];plain=kind in ('imap','submission')
            matches=[dict(name=data['name']+' — '+kind.upper(),protocol=kind,port=port,bind_address=data.get('bind_address','*'),tls_mode='plain' if plain else 'terminate',balance=data.get('balance','roundrobin'),backends=[dict(b,port=port) for b in data['backends']],upstream_tls=not plain,upstream_verify=False,upstream_sni=False,naming='readable',exchange_inherit_pool=True)]
            rows.extend(matches)
        if len(matches)>1:
            # Imported duplicate routes can differ in restrictions. Never collapse them.
            raise ValueError('У этой службы несколько существующих маршрутов. Сохраните их через редактор перенесённого Exchange.')
        for row in matches:
            if row.get('import_pool'):
                raise ValueError('Почтовая служба использует перенесённые ACL. Измените её в редакторе перенесённого Exchange.')
            if row.get('exchange_inherit_pool'):
                port=row['backends'][0]['port']
                row['backends']=[dict(b,port=port) for b in data['backends']]
                row['balance']=data.get('balance','roundrobin')
            row['enabled']=bool(domains) and data.get('enabled',True)
            if not domains:continue
            row['sni_domains']=domains if kind in ('imaps','smtps') else []
            row['sni_routing']=kind in ('imaps','smtps') and bool(domains)
            row['tls_mode']=row.get('tls_mode','terminate') if kind in ('imaps','smtps') else 'plain'
            row['domain']=''
            row['certificate']=certs[0] if certs and kind in ('imaps','smtps') else ''
            row['certificates']=certs if kind in ('imaps','smtps') else []
            if kind not in ('imaps','smtps') or row['tls_mode']!='terminate':row['upstream_tls']=False
            else:row.setdefault('upstream_tls',True)
    return rows

def reconcile(manager, raw, existing, model):
    """Replace owned files while retaining other publications on a shared bind."""
    if not existing or not model.get('domain_bindings') or existing.get('import_pool'):return raw,[]
    old=set(existing.get('certificates',[]));new=set(model.get('certificates',[]))
    removed=old-new
    if not removed:return raw,[]
    from .service_tls import Resolver
    from .tls_selection import select
    report=Resolver(manager.engine,raw).model(existing)
    files=[c['name'] for b in report.get('bindings',[]) for c in b['certificates']]
    keep=list(dict.fromkeys([n for n in files if n not in removed]+model['certificates']))
    return select(manager,raw,existing['id'],keep)
