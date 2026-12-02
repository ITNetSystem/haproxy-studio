"""Compile shared HTTP termination and TLS passthrough onto one public socket."""
import re
import shlex
import socket
import ipaddress
from .services import bindings,overlaps,address

def prepare(manager,base,models,probe=True):
    notes=[]
    incoming=[m for m in models if m.get('enabled') and m.get('sni_routing') and m.get('tls_mode')=='passthrough']
    extra='\n'.join(f.read_text() for f in manager.engine.config_files()[1:])
    for request in incoming:
        parsed=bindings(base);port=request['port'];host=request['bind_address']
        hits=[(s,b) for s in parsed for b in s['binds'] if b['lo']<=port<=b['hi'] and overlaps(host,b['host'])]
        if hits and all(s['mode']=='tcp' and not b['tls'] for s,b in hits):continue
        if hits and (len(hits)!=1 or hits[0][0]['type']!='frontend' or hits[0][0]['mode']!='http' or not hits[0][1]['tls']):continue
        web=[m for m in models if m.get('enabled') and m.get('tls_mode')=='terminate' and m['protocol'] in ('https','http','exchange','studio','websocket','rdwebproxy') and m['port']==port and overlaps(host,m['bind_address'])]
        if not hits and not web:continue
        if any(b['lo']<=port<=b['hi'] and overlaps(host,b['host']) for s in bindings(extra) for b in s['binds']):raise ValueError('Общий TLS-порт также описан в дополнительном файле. Перенесите слушатель в основной конфиг перед преобразованием.')
        names={s['name'] for s in parsed+bindings(extra)}
        def unique(name):
            root=name;n=2
            while name in names:name=root+'_'+str(n);n+=1
            names.add(name);return name
        external=unique('fe_tls_'+str(port));bridge=unique('be_local_https_'+str(port))
        occupied=[b for s in parsed+bindings(extra) for b in s['binds']]
        reserved={m['port'] for m in models if m.get('enabled')}
        def loopback(value):
            if value=='localhost':return True
            try:return ipaddress.ip_address(value.strip('[]')).is_loopback
            except ValueError:return False
        for model in models:
            for b in model.get('backends',[])+[b for r in model.get('routes',[]) for b in r.get('backends',[])]:
                if loopback(b['host']):reserved.add(int(b['port']))
        for s in parsed:
            for server in s.get('servers',[]):
                value=server.get('address','');h,sep,p=value.rpartition(':')
                if sep and p.isdigit() and loopback(h):reserved.add(int(p))
        local=None
        for candidate in range(8443,8544):
            if candidate in reserved or any(b['lo']<=candidate<=b['hi'] and overlaps('127.0.0.1',b['host']) for b in occupied):continue
            if probe:
                try:
                    with socket.socket() as test:test.bind(('127.0.0.1',candidate))
                except OSError:continue
            local=candidate;break
        if local is None:raise ValueError('Не найден свободный локальный порт для HTTPS (8443–8543).')
        if hits:
            section,bind=hits[0]
            if len(section['binds'])!=1 or bind['lo']!=bind['hi'] or ',' in bind['line'].split()[1]:raise ValueError('Для автоматического смешанного TLS нужен один адрес/порт HTTPS-слушателя.')
            parts=shlex.split(bind['line'],comments=True)
            if any(p in parts for p in ('transparent','interface','defer-accept','tfo')):raise ValueError('Специальные параметры публичного bind требуют отдельного переноса в TCP-слушатель.')
            public=parts[1];public_options=' accept-proxy' if 'accept-proxy' in parts else ''
            lines=base.splitlines(True);line=lines[bind['index']]
            line=re.sub(r'^(\s*bind\s+)\S+',lambda m:m[1]+'127.0.0.1:'+str(local),line,count=1)
            if 'accept-proxy' not in parts:line=re.sub(r'^(\s*bind\s+\S+)',r'\1 accept-proxy',line,count=1)
            lines[bind['index']]=line;base=''.join(lines);local_name=section['name']
            for m in models:
                acl=m.get('import_acl')
                if acl and acl['frontend']==local_name:
                    acl.update(listener_port=local,listener_address='127.0.0.1')
                if m in web and not m.get('import_pool'):m['https_frontend']=local_name;m['listener_port']=local
        else:
            public=address('0.0.0.0' if host=='*' else host,port);public_options='';local_name=unique('fe_https_local_'+str(port))
            certs=list(dict.fromkeys(str(manager.certificate_path(c)) for m in web for c in m.get('certificates',[m['certificate']])))
            base+='frontend '+local_name+'\n    bind 127.0.0.1:'+str(local)+' accept-proxy ssl '+' '.join('crt '+c for c in certs)+' alpn h2,http/1.1\n    mode http\n'
            for m in web:m['https_frontend']=local_name;m['listener_port']=local
        if base and not base.endswith('\n'):base+='\n'
        timeout=max([m.get('client_timeout',m.get('timeout',3600)) for m in web]+[request.get('timeout',28800)])
        base+=('# Studio: общий TLS-слушатель; сайты завершают TLS локально, SNI-публикации передаются напрямую.\n'
               'frontend '+external+'\n    bind '+public+public_options+'\n    mode tcp\n    option tcplog\n    timeout client '+str(timeout)+'s\n'
               '    tcp-request inspect-delay 5s\n    tcp-request content accept if { req.ssl_hello_type 1 }\n    default_backend '+bridge+'\n'
               'backend '+bridge+'\n    mode tcp\n    server local_https 127.0.0.1:'+str(local)+' send-proxy-v2\n')
        notes.append('Порт '+str(port)+': общий TCP/SNI-слушатель '+external+'; прежний HTTPS '+local_name+' переносится на 127.0.0.1:'+str(local)+'. Сертификаты и HTTP-правила сохраняются, адрес клиента и исходный порт передаются через PROXY v2. Клиенты без SNI остаются на HTTPS по умолчанию.')
    return base,notes
