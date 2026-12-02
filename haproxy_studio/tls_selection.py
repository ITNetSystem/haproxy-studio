"""Reviewed TLS certificate selection and conservative cleanup of retired publications."""
from pathlib import Path
import re
import shlex
from .core import decode
from .services import clean,bindings
from .service_tls import Resolver,canonical
from .certificate_names import TOKENS


def key(binding):return (binding['frontend'],binding['listener_address'],binding['listener_port'])


def select(manager,raw,identifier,keep):
    _,models=clean(raw);model=next((m for m in models if m['id']==identifier),None)
    if not model or model['tls_mode']!='terminate':raise ValueError('TLS-служба изменилась. Обновите редактор.')
    report=Resolver(manager.engine,raw).model(model)
    choices=report.get('bindings',[])
    if len(choices)!=1:raise ValueError('TLS-вход неоднозначен. Измените его отдельно.')
    if not model.get('enabled',True) and not model.get('import_pool') and not any(s['name']==choices[0]['frontend'] for s in bindings(decode(raw))):
        manager.certificate_check(model)
        return raw,['Выбор сертификатов сохранён для выключенной службы «'+model['name']+'».']
    return update(manager,raw,key(choices[0]),keep)


def update(manager,raw,target,keep):
    if not isinstance(keep,list) or len(keep)>100 or any(not isinstance(n,str) for n in keep):raise ValueError('Выберите сертификаты TLS-входа.')
    base,models=clean(raw);resolver=Resolver(manager.engine,raw);front,host,port=target
    actual=[b for s in resolver.sections if s['name']==front for b in s['binds'] if b['host']==host and b['lo']==port and b['tls']]
    if len(actual)!=1:raise ValueError('TLS-вход не найден однозначно.')
    certs,issues=resolver.bind_files(actual[0])
    if issues:raise ValueError('Нельзя безопасно изменить сертификаты входа: '+'; '.join(issues))
    root=Path(manager.engine.settings['certificate_dir']).resolve()
    current={c['name']:Path(c['path']) for c,_ in certs if Path(c['path']).parent.resolve()==root}
    selected={n:manager.certificate_path(n) for n in dict.fromkeys(keep)}
    reports=[(m,resolver.model(m)) for m in models]
    affected=[(m,r) for m,r in reports if any(key(b)==target for b in r.get('bindings',[]))]
    remove={canonical(p) for n,p in current.items() if n not in selected}
    for m,_ in affected:
        remove.update(canonical(root/n) for n in m.get('certificates',[]) if n not in selected and Path(n).name==n)
        if m.get('certificate') and m['certificate'] not in selected:remove.add(canonical(root/m['certificate']))
    additions={n:p for n,p in selected.items() if n not in current}
    if remove and not additions and not any(canonical(Path(c['path'])) not in remove for c,_ in certs):raise ValueError('На TLS-входе должен остаться хотя бы один сертификат.')
    if not remove and not additions:return raw,[]
    # Only direct crt arguments can be edited. Lists and directory loading stay explicit.
    parts=shlex.split(actual[0]['line'],comments=True)
    if ',' in parts[1] or actual[0]['lo']!=actual[0]['hi']:raise ValueError('Несколько адресов или диапазон портов в одном bind требуют отдельной проверки.')
    if 'crt-list' in parts or any(Path(parts[i+1]).is_dir() for i,t in enumerate(parts[:-1]) if t=='crt'):raise ValueError('crt-list или каталог crt требует отдельного изменения источника сертификатов.')
    from .certificate_info import metadata
    for n,p in additions.items():
        info=metadata(manager.engine,p)
        if not info['readable'] or info['expired'] or info['not_yet_valid']:raise ValueError('Сертификат '+n+' не действует.')
    for model,report in affected:
        names=[n for n in model.get('certificates',[]) if canonical(root/n) not in remove]
        for n in additions:
            if n not in names:names.append(n)
        model['certificates']=names
        for row in model.get('certificate_assignments',[]):
            old_names=row['certificates'];remaining=[n for n in old_names if canonical(root/n) not in remove]
            if not remaining:
                remaining=[n for n in names if resolver.covers(resolver.certificate(root/n),row['domain'])]
            if not remaining:raise ValueError('Сертификат ещё нужен домену '+row['domain']+'.')
            row['certificates']=remaining
        for row in model.get('domain_bindings',[]):
            if row.get('certificate') and canonical(root/row['certificate']) in remove:
                replacement=next((n for n in names if all(resolver.covers(resolver.certificate(root/n),d) for d in row['domains'])),None)
                if not replacement:raise ValueError('Выберите сертификат для доменов '+', '.join(row['domains'])+'.')
                row['certificate']=replacement
        if model.get('certificate') and canonical(root/model['certificate']) in remove:model['certificate']=names[0] if names else ''
        if not model.get('import_pool') and not model['certificate']:raise ValueError('У службы «'+model['name']+'» должен остаться сертификат.')
    targets=[b for s in bindings(base) if s['name']==front for b in s['binds'] if b['host']==host and b['lo']==port and b['tls']]
    if targets:
        if len(targets)!=1:raise ValueError('Исходный TLS-вход неоднозначен.')
        b=targets[0];lines=base.splitlines(True);line=lines[b['index']];spans=list(TOKENS.finditer(line));patches=[]
        for i,span in enumerate(spans[:-1]):
            if span[0]!='crt':continue
            value=shlex.split(spans[i+1][0])[0];path=Path(value) if Path(value).is_absolute() else resolver.crt_base/value
            if canonical(path) in remove:patches.append((span.start(),spans[i+1].end()))
        replacement=' '.join('crt '+str(p) for p in additions.values()) if patches else ''
        first_patch=patches[0] if patches else None
        for start,end in reversed(patches):line=line[:start]+(replacement if (start,end)==first_patch else '')+line[end:]
        appended={} if patches else additions
        # Keep comments after the appended options.
        match=re.search(r'\s+#',line);comment=line[match.start():].rstrip('\r\n') if match else '';body=line[:match.start()] if match else line.rstrip('\r\n')
        lines[b['index']]=body.rstrip()+(' '+' '.join('crt '+str(p) for p in appended.values()) if appended else '')+comment+'\n';base=''.join(lines)
    candidate,warnings=manager.render(base,models,probe=False)
    after=Resolver(manager.engine,candidate)
    def check(name,old,new):
        for row in old.get('rows',[]):
            if row['mode']!='terminate' or not row['domain'] or not any(canonical(Path(c['path'])) in remove for c in row['certificates']):continue
            matches=[r for r in new.get('rows',[]) if r['domain']==row['domain'] and r['frontend']==front and r.get('listener_port',r['port'])==port]
            if not matches or any(r['status'] in ('missing','expired','not_yet_valid','unknown') for r in matches):raise ValueError('Сертификат ещё нужен: '+name+' · '+row['domain']+'. Сначала удалите домен/службу или подключите подходящий сертификат.')
    for model,old in affected:check(model['name'],old,after.model(model))
    from .discovery import discover
    for item in discover(raw,settings=manager.engine.settings):
        if item['frontend']!=front:continue
        old=resolver.discovered(item);new=after.discovered(item)
        if old.get('mode')=='terminate' and not item.get('domains'):
            # A default/opaque manual route may still serve any old certificate name.
            removed=[c for c,_ in certs if canonical(Path(c['path'])) in remove]
            available=[c for r in new.get('rows',[]) for c in r['certificates'] if c['readable'] and not c['expired'] and not c['not_yet_valid']]
            for cert in removed:
                for domain in cert['domains']:
                    covered=any(domain in c['domains'] if domain.startswith('*.') else after.covers(c,domain) for c in available)
                    if not covered:raise ValueError('Ручной маршрут «'+item['name']+'» не ограничен известными доменами. Нельзя подтвердить отвязку сертификата для '+domain+'. Сначала уточните маршрут.')
        check(item['name'],old,new)
    return candidate,warnings+['TLS-вход '+front+': выбранные сертификаты обновлены; общий вход используется всеми его публикациями. PEM-файлы не удаляются.']


def cleanup(manager,before,raw):
    _,old=clean(before);_,new=clean(raw);current={m['id']:m for m in new};resolver=Resolver(manager.engine,before);root=Path(manager.engine.settings['certificate_dir']).resolve();targets={}
    for model in old:
        retired=set(model.get('domains',[]))-set(current.get(model['id'],{}).get('domains',[]))
        if not retired:continue
        report=resolver.model(model)
        for row in report.get('rows',[]):
            if row['mode']!='terminate' or row['domain'] not in retired:continue
            target=(row['frontend'],row.get('listener_address',''),row.get('listener_port',row['port']))
            targets.setdefault(target,set()).update(c['name'] for c in row['certificates'] if Path(c['path']).parent.resolve()==root)
    warnings=[]
    for target,names in targets.items():
        for name in names:
            now=Resolver(manager.engine,raw);found=[b for s in now.sections if s['name']==target[0] for b in s['binds'] if b['host']==target[1] and b['lo']==target[2] and b['tls']]
            if len(found)!=1:continue
            certs,issues=now.bind_files(found[0])
            if issues:continue
            from .registry import ownership
            _,remaining_models=clean(raw);owners=ownership(remaining_models,now)
            required=[m['name'] for m in remaining_models if any(name in r['certificates'] for r in owners[m['id']]) and any(key(b)==target for b in now.model(m).get('bindings',[]))]
            if required:
                warnings.append('Сертификат '+name+' сохранён на общем входе: принадлежит публикациям '+', '.join(dict.fromkeys(required))+'.');continue
            keep=[c['name'] for c,_ in certs if Path(c['path']).parent.resolve()==root and c['name']!=name]
            try:candidate,notes=update(manager,raw,target,keep)
            except ValueError as error:
                warnings.append('Сертификат '+name+' сохранён на общем входе: '+str(error));continue
            checked=manager.engine.validate(candidate)
            if checked['ok']:raw=candidate;warnings+=notes
            else:warnings.append('Автоматическая отвязка '+name+' не прошла проверку HAProxy; привязка сохранена. '+checked.get('output',''))
    return raw,warnings
