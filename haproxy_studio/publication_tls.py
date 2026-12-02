"""Per-publication certificate choices, independent of shared bind inventories."""
import copy
from .services import clean
from .service_tls import Resolver
from .registry import ownership

def normalize(manager,data,model):
    if 'certificate_assignments' not in data:return model
    rows=data['certificate_assignments']
    if not isinstance(rows,list) or len(rows)>32:raise ValueError('Некорректные привязки сертификатов публикации.')
    seen=set();result=[]
    for r in rows:
        if not isinstance(r,dict) or not isinstance(r.get('domain'),str) or r['domain'] in seen:raise ValueError('Привязка сертификата относится к неизвестному или повторяющемуся домену.')
        if r['domain'] not in model.get('domains',[]) and not (r['domain']=='' and not model.get('sni_routing')):continue
        names=r.get('certificates')
        if not isinstance(names,list) or not 1<=len(names)<=4:raise ValueError('Выберите сертификат домена публикации.')
        for name in names:manager.certificate_path(name)
        seen.add(r['domain']);result.append(dict(domain=r['domain'],certificates=list(dict.fromkeys(names))))
    model['certificate_assignments']=result
    return model

def select(manager,raw,existing,changes):
    if not existing or existing['tls_mode']!='terminate':raise ValueError('Выбор сертификата доступен существующей публикации с TLS на HAProxy.')
    if not isinstance(changes,list) or not 1<=len(changes)<=32:raise ValueError('Некорректный выбор сертификатов публикации.')
    resolver=Resolver(manager.engine,raw);base,models=clean(raw);links=ownership(models,resolver)[existing['id']]
    desired={r['domain']:r['certificates'] for r in links};changed=set()
    for row in changes:
        if not isinstance(row,dict) or row.get('domain') not in desired or row['domain'] in changed:raise ValueError('Изменение сертификата относится к неизвестному или повторяющемуся домену.')
        certs=row.get('certificates')
        if not isinstance(certs,list) or not 1<=len(certs)<=4:raise ValueError('Выберите сертификат домена.')
        for name in certs:manager.certificate_path(name)
        manager.certificate_check(dict(certificate=certs[0],certificates=certs,domains=[row['domain']] if row['domain'] else []))
        desired[row['domain']]=list(dict.fromkeys(certs));changed.add(row['domain'])
    for row in links:
        if row['status']=='ambiguous' and not desired[row['domain']]:raise ValueError('У домена '+row['domain']+' несколько сертификатов одного типа. Выберите сертификат явно.')
    assignments=[dict(domain=d,certificates=certs) for d,certs in desired.items() if certs]
    previous={n for r in links for n in r['certificates']}
    for r in resolver.model(existing)['rows']:
        if r['domain'] in changed:previous.update(c['name'] for c in r['certificates'])
    chosen={n for r in assignments for n in r['certificates']}
    removed=previous-chosen
    batch=getattr(manager.engine,'certificate_batch',{})
    target_keys={(b['frontend'],b['listener_address'],b['listener_port']) for b in resolver.model(existing).get('bindings',[])}
    for owner in models:
        if owner['id']==existing['id']:continue
        owner_keys={(b['frontend'],b['listener_address'],b['listener_port']) for b in resolver.model(owner).get('bindings',[])}
        if not target_keys.intersection(owner_keys):continue
        proposed={r['domain']:r['certificates'] for r in batch.get(owner['id'],[])}
        for binding in ownership([owner],resolver)[owner['id']]:
            used=removed.intersection(binding['certificates'])
            if used and not (binding['domain'] in proposed and not used.intersection(proposed[binding['domain']])):
                raise ValueError('Сертификат '+', '.join(sorted(used))+' принадлежит также публикации «'+owner['name']+'» ('+binding['domain']+'). Используйте перенос привязок в разделе сертификатов для общей замены.')
    bound=list(dict.fromkeys(c['name'] for b in resolver.model(existing).get('bindings',[]) for c in b['certificates']))
    keep=list(dict.fromkeys([n for n in bound if n not in previous-chosen]+sorted(chosen)))
    from .tls_selection import select as select_listener
    candidate,notes=select_listener(manager,raw,existing['id'],keep)
    return candidate,assignments,notes
