"""Typed service compiler. Managed blocks round-trip through the main config."""
import base64
import hashlib
import ipaddress
import json
import re
import secrets
import socket
import ssl
import time
from pathlib import Path
from .core import Conflict, decode, encode, mask
from .naming import backend_name
from .settings import studio_proxy_host

PRESETS = {
    'exchange': ('Microsoft Exchange / Outlook',443,443,'http','terminate','OWA, Autodiscover, MAPI, ActiveSync, EWS, RPC, OAB и управляемый доступ к ECP.'),
    'https': ('Сайт HTTPS',443,80,'http','terminate','Домен и сертификат на HAProxy. Поддерживает обычные страницы и WebSocket (WSS). Сервер может работать по HTTP.'),
    'http': ('Сайт HTTP',80,80,'http','plain','Обычный сайт без TLS. Для публичного сайта лучше HTTPS.'),
    'websocket': ('WebSocket / веб-приложение',443,80,'http','terminate','HTTPS с поддержкой долгих WebSocket-соединений.'),
    'rdgateway': ('RD Gateway — RDP через HTTPS (443)',443,443,'tcp','passthrough','Подключение mstsc через Windows RD Gateway по TCP/443. Если RD Web и Gateway используют один сервер и имя, эта публикация передаёт также портал и HTML5. Сертификат на Windows; UDP/3391 настраивается отдельно.'),
    'rdweb': ('RDS: RD Web — сквозной TLS до IIS',443,443,'tcp','passthrough','Веб-портал RDS: обычная страница или HTML5-клиент. Сквозной TLS до IIS, сертификат на Windows. Не создаёт роль RD Gateway.'),
    'rdwebproxy': ('RD Web — веб-портал и HTML5 (443)',443,443,'http','terminate','Портал /RDWeb/ и HTML5 с сертификатом на HAProxy и HTTPS до IIS. Публикация портала не настраивает RD Gateway для mstsc. Для общего имени портала и шлюза используйте RD Gateway со сквозным TLS.'),
    'studio': ('HAProxy Studio — эта панель',443,9130,'http','terminate','Публикация панели с сертификатом HAProxy, корневым редиректом и завершающим слешем. Предложит сменить public_url после применения.'),
    'rds': ('RDP — ферма RDS с брокером (3389)',3389,3389,'tcp','plain','Ферма рабочих столов RDS: вход через брокер или маршрутизация на Session Host по токену брокера. Шифрование и NLA остаются на Windows.'),
    'rdp': ('RDP — прямое подключение (3389)',3389,3389,'tcp','plain','Прозрачная передача RDP. Шифрование и учётные записи на Windows-сервере.'),
    'ssh': ('SSH',22,22,'tcp','plain','Прозрачная передача SSH. Выберите свободный внешний порт, например 2222.'),
    'smtp': ('Почта SMTP 25 / STARTTLS',25,25,'tcp','plain','Доставка почты между серверами. STARTTLS и сертификат обслуживает почтовый сервер.'),
    'submission': ('Почта SMTP 587 / STARTTLS',587,587,'tcp','plain','Отправка почты из почтовых клиентов через SMTP. Авторизацию и STARTTLS обслуживает почтовый сервер.'),
    'smtps': ('Почта SMTPS (465)',465,465,'tcp','passthrough','TLS до почтового сервера или расшифровка сертификатом на HAProxy.'),
    'imap': ('Почта IMAP / STARTTLS (143)',143,143,'tcp','plain','IMAP и STARTTLS проходят без изменения. TLS и сертификат обслуживает почтовый сервер.'),
    'pop3': ('Почта POP3 / STARTTLS (110)',110,110,'tcp','plain','POP3 и переход на TLS передаются прозрачно почтовому серверу.'),
    'sieve': ('Почта ManageSieve / STARTTLS (4190)',4190,4190,'tcp','plain','Управление почтовыми фильтрами Sieve; STARTTLS остаётся на почтовом сервере.'),
    'imaps': ('Почта IMAPS (993)',993,993,'tcp','passthrough','Защищённый доступ к почтовому ящику.'),
    'pop3s': ('Почта POP3S (995)',995,995,'tcp','passthrough','Защищённое получение почты по POP3.'),
    'mysql': ('База данных MySQL',3306,3306,'tcp','plain','TCP-передача MySQL. Рекомендуется ограничить доступ по IP.'),
    'postgresql': ('База данных PostgreSQL',5432,5432,'tcp','plain','Нативное согласование PostgreSQL TLS сохраняется на сервере.'),
    'redis': ('Redis',6379,6379,'tcp','plain','TCP-передача Redis. Настройте пароль сервера и список разрешённых IP.'),
    'tcp': ('Другой TCP-сервис',8080,8080,'tcp','plain','Прозрачная передача произвольного TCP-протокола.'),
    'tls': ('Другой TLS-сервис',8443,443,'tcp','passthrough','Сквозной TLS или TLS-терминация на HAProxy.'),
}

EXISTING_ONLY_PRESETS = frozenset({'rdweb', 'rds', 'sieve', 'websocket'})

BLOCK = re.compile(r'(?m)^[ \t]*# studio-begin ([a-f0-9]{16}) (\w+) ([a-f0-9]{64})\n(.*?)^[ \t]*# studio-end \1 \2\n?', re.S)
TLSBASE = re.compile(r'(?m)^[ \t]*# studio-tls-base ([A-Za-z0-9_=-]+)\n([^\n]*\n?)')
HEADER = re.compile(r'^(global|defaults|frontend|backend|listen|userlist|resolvers|peers|cache|program|ring|mailers)\b(?:\s+(\S+))?')

def packed(value):
    return base64.urlsafe_b64encode(json.dumps(value,ensure_ascii=True,separators=(',',':')).encode()).decode()

def unpacked(value):
    return json.loads(base64.urlsafe_b64decode(value).decode())

def block(identifier, kind, body):
    body = body if body.endswith('\n') else body+'\n'
    return '# studio-begin '+identifier+' '+kind+' '+hashlib.sha256(encode(body)).hexdigest()+'\n'+body+'# studio-end '+identifier+' '+kind+'\n'

def clean(raw):
    source = decode(raw)
    models = []
    for match in BLOCK.finditer(source):
        if hashlib.sha256(encode(match[4])).hexdigest()!=match[3]:
            raise ValueError('Служебный блок изменён вручную. Восстановите его из истории перед работой с мастером.')
        if match[2]=='model':
            found=re.search(r'^# studio-model (\S+)$',match[4],re.M)
            if not found:raise ValueError('Повреждены данные сервиса мастера.')
            model=unpacked(found[1])
            if not isinstance(model,dict):raise ValueError('Повреждены данные сервиса: ожидается объект.')
            if any(m['id']==match[1] for m in models):raise ValueError('Повторяющийся идентификатор сервиса в конфигурации.')
            if model.get('id')!=match[1]:raise ValueError('Повреждён идентификатор сервиса.')
            models.append(model)
    source=BLOCK.sub('',source)
    def restore(match):
        entry=unpacked(match[1])
        if hashlib.sha256(encode(match[2])).hexdigest()!=entry['hash']:
            raise ValueError('TLS-вход изменён вручную. Восстановите его перед работой с мастером.')
        return entry['line']
    source=TLSBASE.sub(restore,source)
    if '# studio-begin ' in source or '# studio-tls-base ' in source:
        raise ValueError('Незавершённый служебный блок. Восстановите конфигурацию из истории.')
    return source,models

def number(value,label,minimum=1,maximum=65535):
    if isinstance(value,bool) or not re.fullmatch(r'\d+',str(value)):
        raise ValueError(label+': укажите целое число.')
    result=int(value)
    if not minimum<=result<=maximum:raise ValueError(label+': допустимо от '+str(minimum)+' до '+str(maximum)+'.')
    return result

def hostname(value,label='Адрес сервера',allow_underscore=False):
    if not isinstance(value,str):raise ValueError(label+': укажите IP или домен.')
    value=value.strip().rstrip('.')
    if value.startswith('[') and value.endswith(']'):value=value[1:-1]
    try:return str(ipaddress.ip_address(value))
    except ValueError:pass
    try:value=value.encode('idna').decode('ascii').lower()
    except UnicodeError:raise ValueError(label+': некорректный домен.')
    if len(value)>253 or not value or not all(re.fullmatch(r'[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?' if allow_underscore else r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?',part) for part in value.split('.')):
        raise ValueError(label+': укажите только домен или IP, без протокола, порта и пути.')
    return value

def address(host,port):
    return ('['+host+']' if ':' in host else host)+':'+str(port)

def bindings(source):
    lines=source.splitlines(keepends=True);result=[];current=None;default_mode='tcp';in_defaults=False
    for index,line in enumerate(lines):
        found=HEADER.match(line.lstrip())
        if found:
            in_defaults=found[1]=='defaults'
            current=dict(name=found[2] or found[1],type=found[1],start=index,mode=default_mode,binds=[],lines=[])
            result.append(current)
        elif current:
            current['lines'].append((index,line))
            parts=line.strip().split()
            if len(parts)>1 and parts[0]=='mode':
                current['mode']=parts[1]
                if in_defaults:default_mode=parts[1]
            if len(parts)>1 and parts[0]=='bind':
                for target in parts[1].split(','):
                    found=re.fullmatch(r'(\[[^]]+\]|[^:]*):(\d+)(?:-(\d+))?',target)
                    if found:
                        current['binds'].append(dict(host=found[1].strip('[]') or '*',lo=int(found[2]),hi=int(found[3] or found[2]),index=index,line=line,tls='ssl' in parts))
    return result

def overlaps(a,b):
    return a==b or a in ('*','0.0.0.0','::') or b in ('*','0.0.0.0','::')

class ServiceManager:
    def __init__(self,engine):self.engine=engine

    def normalize(self,data,identifier):
        if not isinstance(data,dict):raise ValueError('Ожидаются поля сервиса.')
        from .domain_bindings import prepare
        data=prepare(self,data)
        protocol=data.get('protocol','https')
        if protocol not in PRESETS:raise ValueError('Выберите поддерживаемый протокол.')
        if protocol=='exchange':
            data=dict(data)
            for key,value in dict(upstream_tls=True,health='http',health_path='/owa/healthcheck.htm',timeout=3600).items():data.setdefault(key,value)
        if protocol in ('rdwebproxy','studio'):
            data=dict(data)
            if protocol=='rdwebproxy':
                for key,value in dict(upstream_tls=True,health='http',health_path='/RDWeb/',balance='source').items():data.setdefault(key,value)
            else:
                proxy_host=studio_proxy_host(self.engine.settings)
                if proxy_host is None:
                    raise ValueError('Укажите конкретный IPv4-адрес сетевого интерфейса в настройке bind Studio. Тогда 127.0.0.1 будет доступен для локального HTTP.')
                base_path=self.engine.settings['base_path'] or '/'
                for key,value in dict(path=base_path,backends=[dict(host=proxy_host,port=self.engine.settings['port'])],root_redirect=base_path.rstrip('/')+'/',redirect_root=True,canonical_slash=base_path!='/',health='http',health_path=base_path.rstrip('/')+'/api/health',strip_prefix=False).items():data.setdefault(key,value)
        if protocol=='rds':
            data=dict(data)
            data.setdefault('balance','leastconn')
            data.setdefault('timeout',28800)
        if protocol in ('rdgateway','rdweb'):
            data=dict(data)
            data.setdefault('balance','source')
            data.setdefault('timeout',28800 if protocol=='rdgateway' else 3600)
            data.setdefault('sni_routing',True)
            data.setdefault('sni_domains',data.get('domains') or data.get('domain',''))
        redirect_only=protocol=='http' and data.get('http_action')=='redirect'
        if redirect_only:
            data=dict(data);data.setdefault('health','none')
        preset=PRESETS[protocol];name=data.get('name','')
        if not isinstance(name,str) or not 1<=len(name.strip())<=80 or any(ord(c)<32 for c in name):raise ValueError('Название сервиса: от 1 до 80 обычных символов.')
        mode=data.get('tls_mode',preset[4]);http=preset[3]=='http'
        allowed=('plain','terminate') if http else (('passthrough','terminate') if protocol in ('smtps','imaps','pop3s','tls','rdgateway','rdweb') else ('plain',))
        if mode not in allowed:raise ValueError('Выбранный TLS-режим несовместим с протоколом. RDP, SSH и STARTTLS передаются прозрачно.')
        if protocol in ('https','websocket','exchange','rdwebproxy','studio') and mode!='terminate':raise ValueError('Для HTTPS выберите TLS-терминацию. Для сквозного TLS используйте шаблон TLS-сервис.')
        if protocol in ('rdgateway','rdweb') and mode!='passthrough':raise ValueError('RD Gateway / RD Web в этом шаблоне используют сквозной TLS до Windows. Сертификат устанавливается на Windows-сервере.')
        if protocol=='http' and mode!='plain':raise ValueError('Для защищённого сайта используйте шаблон HTTPS.')
        public=data.get('bind_address','*')
        if public!='*':
            try:public=str(ipaddress.ip_address(public))
            except (ValueError,TypeError):raise ValueError('Адрес прослушивания: * или IP этого сервера.')
        domain=hostname(data.get('domain',''),'Домен сайта',allow_underscore=protocol=='http') if http else ''
        if http:
            try:ipaddress.ip_address(domain);raise ValueError('Для сайта укажите доменное имя, а не IP.')
            except ValueError as error:
                if 'Для сайта' in str(error):raise
        path=data.get('path','/') if http else '/'
        if not isinstance(path,str) or not re.fullmatch(r'/[A-Za-z0-9/_~.\-]*',path) or '..' in path or len(path)>256:raise ValueError('Путь должен начинаться с / и не содержать пробелы, параметры или ..')
        path=path.rstrip('/') or '/'
        backends=data.get('backends',[])
        if not isinstance(backends,list) or not (0 if redirect_only else 1)<=len(backends)<=16:raise ValueError('Добавьте от 1 до 16 серверов.')
        servers=[]
        for row in backends:
            if not isinstance(row,dict):raise ValueError('Некорректная строка сервера.')
            servers.append(dict(host=hostname(row.get('host','')),port=number(row.get('port',preset[2]),'Порт сервера'),weight=number(row.get('weight',1),'Вес',1,256),backup=row.get('backup',False) is True))
        if servers and all(s['backup'] for s in servers) and not data.get('import_pool'):raise ValueError('Нужен хотя бы один основной сервер, не только резервные.')
        balance=data.get('balance','roundrobin')
        if balance not in ('roundrobin','leastconn','source'):raise ValueError('Некорректная балансировка.')
        cidrs=data.get('allowed_ips','')
        if not isinstance(cidrs,str) or len(cidrs)>4096:raise ValueError('Некорректный список разрешённых IP.')
        networks=[]
        for item in re.split(r'[\s,;]+',cidrs.strip()):
            if not item:continue
            try:networks.append(str(ipaddress.ip_network(item,strict=False)))
            except ValueError:raise ValueError('В списке доступа используйте IP или CIDR, например 192.0.2.10 или 10.0.0.0/8.')
        if len(networks)>64:raise ValueError('Не более 64 разрешённых сетей.')
        health=data.get('health','tcp')
        if health not in ('none','tcp','http','smtp','tls') or health=='http' and not http or health=='smtp' and protocol not in ('smtp','submission','smtps'):raise ValueError('HTTP-проверка доступна только для веб-сервисов.')
        health_path=data.get('health_path','/')
        if not isinstance(health_path,str) or not re.fullmatch(r'/[A-Za-z0-9/_~.\-?=&%]*',health_path) or len(health_path)>256:raise ValueError('Некорректный путь проверки доступности.')
        upstream_tls=data.get('upstream_tls',False) is True
        if mode=='passthrough' and upstream_tls:raise ValueError('При сквозном TLS повторное шифрование к серверу не требуется.')
        upstream_name=hostname(data.get('upstream_name') or domain or servers[0]['host'],'TLS-имя сервера') if upstream_tls else ''
        host_override=data.get('host_override','').strip() if http else ''
        if host_override:host_override=hostname(host_override,'Заголовок Host')
        certificate=data.get('certificate','') if mode=='terminate' else ''
        if mode=='terminate' and not data.get('import_pool'):self.certificate_path(certificate)
        model=dict(id=identifier,name=name.strip(),protocol=protocol,enabled=data.get('enabled',True) is True,port=number(data.get('port',preset[1]),'Внешний порт'),bind_address=public,domain=domain,path=path,tls_mode=mode,certificate=certificate,backends=servers,balance=balance,allowed_ips=' '.join(networks),health=health,health_path=health_path,upstream_tls=upstream_tls,upstream_verify=data.get('upstream_verify',True) is True,upstream_name=upstream_name,host_override=host_override,redirect=http and mode=='terminate' and data.get('redirect',True) is True,http_port=number(data.get('http_port',80),'Порт HTTP'),strip_prefix=http and path!='/' and data.get('strip_prefix',False) is True,hsts=http and mode=='terminate' and data.get('hsts',False) is True,timeout=number(data.get('timeout',3600),'Таймаут',5,86400),check_interval=number(data.get('check_interval',5),'Интервал проверок',1,300),maxconn=number(data.get('maxconn',0),'Лимит на сервер',0,100000),proxy_protocol=data.get('proxy_protocol',False) is True)
        if 'exchange_label' in data:
            label=data['exchange_label']
            if not isinstance(label,str) or not 1<=len(label.strip())<=80 or any(ord(c)<32 for c in label):raise ValueError('Название Exchange: от 1 до 80 символов без переносов строк.')
            model['exchange_label']=label.strip()
        if protocol in ('rdgateway','rdweb'):
            if upstream_tls or model['proxy_protocol'] or health not in ('none','tcp'):raise ValueError('RD Gateway / RD Web: используйте TCP-проверку без дополнительного TLS и PROXY protocol до Windows.')
        if protocol=='rds':
            model['rds_mode']=data.get('rds_mode','broker')
            if model['rds_mode'] not in ('broker','token'):raise ValueError('Выберите схему подключения RDS.')
            if upstream_tls or model['proxy_protocol'] or health not in ('none','tcp'):raise ValueError('RDS передаётся без изменения: отключите дополнительный TLS, PROXY protocol и используйте TCP-проверку.')
            if model['rds_mode']=='token':
                for server in servers:
                    try:ipaddress.IPv4Address(server['host'])
                    except ipaddress.AddressValueError:raise ValueError('Для токенного режима укажите реальные IPv4-адреса всех Session Host, на которые перенаправляет брокер.')
        if model['redirect'] and model['http_port']==model['port']:raise ValueError('HTTP и HTTPS должны использовать разные порты.')
        for server in servers:
            try:loop=ipaddress.ip_address(server['host']).is_loopback
            except ValueError:loop=server['host']=='localhost'
            if loop and server['port']==model['port'] and model['bind_address'] in ('*','0.0.0.0','::','127.0.0.1','::1'):raise ValueError('Внешний порт и локальный порт сервера совпадают: получится петля. Выберите другой внешний порт.')
        from .enterprise import normalize
        from .preserve import normalize as preserve
        from .naming import normalize as normalize_names
        from .rdweb import normalize as normalize_rdweb
        from .service_types import normalize as normalize_type
        from .naming import normalize_acl
        if data.get('exchange_parent'):
            if not isinstance(data['exchange_parent'],str) or not re.fullmatch(r'[a-f0-9]{16}',data['exchange_parent']):raise ValueError('Некорректная связь Exchange.')
            model['exchange_parent']=data['exchange_parent']
            if 'exchange_inherit_pool' in data:model['exchange_inherit_pool']=data['exchange_inherit_pool'] is True
        if 'domain_bindings' in data:model['domain_bindings']=data['domain_bindings']
        from .publication_tls import normalize as normalize_publication_tls
        return normalize_publication_tls(self,data,normalize_acl(data,normalize_type(data,normalize_names(data,preserve(self,data,normalize_rdweb(data,normalize(self,data,model)))))))

    def certificate_path(self,name):
        if not isinstance(name,str) or not re.fullmatch(r'[A-Za-z0-9_.-]+\.pem',name):raise ValueError('Выберите сертификат из списка или загрузите PEM/CRT и ключ.')
        root=Path(self.engine.settings['certificate_dir']).resolve();path=root/name
        if not path.is_file() or path.resolve().parent!=root:raise ValueError('Сертификат не найден в настроенном каталоге.')
        if re.search(r'[\s#\\]',str(path)):raise ValueError('Путь сертификата должен быть без пробелов и служебных символов.')
        return path

    def certificate_check(self,model):
        from .enterprise import certificates
        certificates(self,model)

    def catalog(self):
        raw,revision=self.engine.snapshot();base,models=clean(raw)
        from .service_types import annotate
        annotate(models,base,self.engine.settings)
        rows=self.engine.overview()['rows']
        runtime={m['id']:[row for row in rows if row['pxname']==backend_name(m) and row['svname'] not in ('FRONTEND','BACKEND')] for m in models}
        from .enterprise import route_key
        from .acl_import import pool_servers
        base_sections={s['name']:s for s in bindings(base) if s['type']=='backend'}
        for m in models:
            if m.get('import_pool') in base_sections:m['backends']=pool_servers(base_sections[m['import_pool']])
        route_runtime={m['id']:[dict(path=row['path'],action=row['action'],rows=[entry for entry in rows if entry['pxname']==backend_name(m,row) and entry['svname'] not in ('FRONTEND','BACKEND')]) for index,row in enumerate(m.get('routes',[]))] for m in models}
        from .monitoring import service_status
        statuses={m['id']:service_status(m,runtime[m['id']],route_runtime[m['id']]) for m in models}
        from .resources import Resources
        pools={b['name']:b for b in Resources(self.engine).backends()['backends']}
        for m in models:
            if m.get('import_pool') in pools:
                m['import_pool_id']=pools[m['import_pool']]['id']
                m['import_pool_blocked']=pools[m['import_pool']].get('edit_blocked',pools[m['import_pool']]['blocked'])
                from .import_settings import inspect as inspect_import
                m['import_settings']=inspect_import(base,m,models)
        from .exchange_groups import groups as exchange_groups
        grouped_exchange=exchange_groups(models,base,self.engine.settings)
        from .discovery import discover
        inventory_raw=b'';source_spans=[];offset=1
        for file in self.engine.config_files():
            content=file.read_bytes()
            if not content.endswith(b'\n'):content+=b'\n'
            end=offset+len(content.splitlines())-1
            source_spans.append((offset,end,file.name));offset=end+1;inventory_raw+=content
        from .diagnostics import compatibility,ssl_issues
        diagnostic={}
        if not self.engine.settings['read_only']:
            build=compatibility(self.engine.settings['haproxy_binary'],self.engine.command)
            diagnostic=dict(validation=self.engine.validate(raw),ssl_library=build['ssl_library'],ssl_issues=ssl_issues(raw,build))
        from .starttls import inspect as inspect_starttls
        starttls_frontends=inspect_starttls(self)
        from .exchange_mail import attach_inventory
        discovered=[dict(item,pool_id=pools.get(item['backend'],{}).get('id'),editable=bool(not item['infrastructure'] and pools.get(item['backend']) and not pools[item['backend']].get('edit_blocked',pools[item['backend']]['blocked']))) for item in discover(inventory_raw,rows,source_spans,self.engine.settings)]
        attach_inventory(grouped_exchange,discovered,models)
        from .service_tls import Resolver
        certificates=self.engine.certificates()['certificates']
        tls=Resolver(self.engine,inventory_raw,certificates)
        # Share the same OpenSSL-backed verdict with the certificate picker.
        names={d for m in models for d in m.get('domains',[])}
        for cert in certificates:
            public=tls.certificate(self.certificate_path(cert['name']))
            cert['coverage']={domain:tls.covers(public,domain) for domain in sorted(names)}
        service_tls={m['id']:tls.model(m) for m in models}
        discovered_tls={item['id']:tls.discovered(item) for item in discovered}
        from .registry import ownership
        service_bindings=ownership(models,tls)
        registry_info=dict(storage='configuration',stale=False)
        if getattr(self.engine,'registry',None):registry_info,service_bindings=self.engine.registry.inspect(raw,revision,service_bindings)
        settings = self.engine.settings
        studio = dict(bind=settings['bind'], port=settings['port'], base_path=settings['base_path'],
                      public_url=settings['public_url'], direct_https=bool(settings.get('tls_cert')),
                      proxy_host=studio_proxy_host(settings), name=settings.get('studio_name', 'HAProxy Studio'),
                      certificate=settings.get('studio_certificate_label') or
                      (Path(settings['tls_cert']).name if settings.get('tls_cert') else ''))
        return dict(registry=registry_info,service_bindings=service_bindings,service_tls=service_tls,discovered_tls=discovered_tls,starttls_frontends=starttls_frontends,exchange_groups=grouped_exchange,diagnostic=diagnostic,discovered_services=discovered,studio=studio,service_status=statuses,route_runtime=route_runtime,runtime=runtime,services=models,revision=revision,read_only=self.engine.settings['read_only'],presets=[dict(id=k,label=v[0],port=v[1],backend_port=v[2],kind=v[3],tls=v[4],description=v[5],new_publication=k not in EXISTING_ONLY_PRESETS) for k,v in PRESETS.items()],certificates=certificates,https_frontends=[dict(name=s['name'],port=b['lo'],address=b['host']) for s in bindings(base) if s['type']=='frontend' and s['mode']=='http' for b in s['binds'] if b['tls']],listeners=[dict(name=s['name'],mode=s['mode'],bindings=[dict(address=b['host'],port=b['lo'],tls=b['tls']) for b in s['binds']]) for s in bindings(decode(inventory_raw)) if s['binds']],notes=['DNS домена должен указывать на этот сервер. Внешний firewall и правила облачного провайдера настраиваются у провайдера.','Веб-сайты могут разделять HTTP/HTTPS-вход. RDP, почта и сквозной TLS используют отдельный TCP-порт.'])

    def render(self,base,models,probe=True,owned_bindings=None,*,warning_service_ids=None):
        from .mixed_tls import prepare as prepare_mixed
        base,mixed_notes=prepare_mixed(self,base,models,probe)
        lines=base.splitlines(keepends=True);parsed=bindings(base)
        prefixes=[m['acl_prefix'].lower() for m in models if m.get('acl_prefix')]
        if len(prefixes)!=len(set(prefixes)):raise ValueError('Префиксы ACL сервисов должны различаться.')
        extra=''
        if self.engine.extra and self.engine.extra.is_dir():extra='\n'.join(decode(p.read_bytes()) for p in sorted(self.engine.extra.glob('*.cfg')))
        other=bindings(extra)
        from .naming import names as pool_names
        used={s['name'].lower() for s in parsed+other if s['type'] in ('backend','listen')}
        for model in models:
            for name in pool_names(model):
                if name.lower() in used:raise ValueError('Имя backend уже используется: '+name+'. Выберите другое имя в настройках сервиса.')
                used.add(name.lower())
        insertions={};tls_add={};tail=[];claimed=[];warnings=list(mixed_notes)
        def labelled(model, description, body):
            name = ' '.join(model['name'].splitlines())
            return f'# Сервис «{name}» — {description}\n{body}'

        def add(index, model, kind, body):
            descriptions = {
                'redirect': 'перенаправление HTTP на HTTPS',
                'policy': 'условия и обработка HTTP-запросов',
                'route': 'выбор группы серверов',
            }
            if kind.startswith('aclroute'):
                number = int(kind.removeprefix('aclroute')) + 1
                description = f"правило маршрутизации №{number} из исходного конфига → {model['import_pool']}"
            else:
                description = descriptions[kind]
                if kind in ('redirect', 'policy') and model.get('http_action') == 'redirect':
                    description = 'перенаправление HTTP-запросов'
            content = labelled(model, description, body)
            insertions.setdefault(index, []).append(
                (1 if kind == 'route' else 0, block(model['id'], kind, content))
            )
        def listener(model,port,tls,http_redirect=False):
            from .preserve import resolve_https
            if model.get('tcp_frontend') and not http_redirect:
                target=next((s for s in parsed if s['name']==model['tcp_frontend'] and s['mode']=='tcp'),None)
                if not target or not any(b['lo']<=port<=b['hi'] and b['tls']==tls and overlaps(model['bind_address'],b['host']) for b in target['binds']):raise ValueError('Существующий TCP-вход не соответствует выбранным порту, адресу или TLS. Сначала согласуйте изменение входа в конфигурации.')
            resolved=resolve_https(model,parsed+other,models) if tls and PRESETS[model['protocol']][3]=='http' else None
            layered=bool(resolved and resolved[2])
            if resolved:
                model['listener_port']=resolved[1]['lo'];model['route_port']=model['port'] if 'accept-proxy' in resolved[1]['line'].split() else resolved[1]['lo'];port=resolved[1]['lo']
            hits=[(s,b) for s in parsed+other for b in s['binds'] if b['lo']<=port<=b['hi'] and overlaps(model['bind_address'],b['host'])]
            if resolved:hits=[(resolved[0],resolved[1])]
            if not hits:
                for s in claimed:
                    if s['port']==port and overlaps(s['address'],model['bind_address']):
                        if (http_redirect or PRESETS[model['protocol']][3]=='http') and s['http'] and tls==s['tls']:return s['name']
                        if model.get('sni_routing') and not s['http'] and tls==s['tls'] and all(m.get('sni_routing') for m in s['models']):return s['name']
                        raise ValueError('Порт '+str(port)+' уже используется другим сервисом мастера.')
                if probe and not any(b['lo']<=port<=b['hi'] and overlaps(model['bind_address'],b['host']) for b in (owned_bindings or [])):
                    family=socket.AF_INET6 if ':' in model['bind_address'] else socket.AF_INET
                    try:
                        with socket.socket(family) as sock:
                            sock.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
                            sock.bind(('0.0.0.0' if model['bind_address']=='*' else model['bind_address'],port))
                    except OSError:raise ValueError('Порт '+str(port)+' занят другим процессом или IP недоступен на этом сервере.')
                name='studio_fe_'+model['id']+'_'+str(port)
                claimed.append(dict(name=name,port=port,address=model['bind_address'],tls=tls,http=http_redirect or PRESETS[model['protocol']][3]=='http',models=[],redirects=[]))
                return name
            if any(s in other for s,b in hits):raise ValueError('Порт '+str(port)+' описан в дополнительном .cfg. Мастер не меняет этот файл: выберите свободный порт.')
            names=set(s['name'] for s,b in hits)
            if len(names)!=1:raise ValueError('Несколько входов используют порт '+str(port)+'. Выберите отдельный порт.')
            section=hits[0][0]
            compatible_http=(http_redirect or PRESETS[model['protocol']][3]=='http') and section['mode']=='http'
            compatible_sni=model.get('sni_routing') and section['mode']=='tcp'
            compatible_tcp=model.get('tcp_frontend')==section['name'] and section['mode']=='tcp' and not any(re.match(r'\s*default_backend\b',line) for _,line in section['lines'])
            if not (compatible_http or compatible_sni or compatible_tcp) or any(b['tls']!=tls for s,b in hits):raise ValueError('Порт '+str(port)+' уже занят несовместимым входом '+section['name']+'. Выберите другой внешний порт.')
            if not layered and model['bind_address'] in ('*','0.0.0.0','::') and all(b['host'] not in ('*','0.0.0.0','::') for s,b in hits):raise ValueError('Вход на этом порту доступен только на отдельном IP. Укажите тот же IP или свободный порт.')
            if compatible_sni:
                if model['protocol'] in ('rdgateway','rdweb'):
                    if not any(re.match(r'\s*tcp-request inspect-delay\b',line) for _,line in section['lines']):raise ValueError('Для общего TLS-входа нужен tcp-request inspect-delay. Настройте его перед публикацией SNI или выберите отдельный IP/порт.')
                    for existing in parsed+other:
                        if existing['mode']=='http' and any(('hdr(host)' in line or 'txn.host' in line) and any(d in re.findall(r'[a-z0-9-]+(?:\.[a-z0-9-]+)+',line.lower()) for d in model['domains']) for _,line in existing['lines']):raise ValueError('Домен уже указан в ручном HTTP-входе '+existing['name']+'. SNI-публикация перехватит его. Выберите другой домен или сначала согласуйте перенос существующего маршрута.')
                for _,line in section['lines']:
                    if ('ssl_fc_sni' in line or 'req.ssl_sni' in line) and any(d in re.findall(r'[a-z0-9-]+(?:\.[a-z0-9-]+)+',line.lower()) for d in model['domains']):raise ValueError('SNI-домен уже используется ручными правилами этого входа.')
                if model.get('sni_default') and any(re.match(r'\s*default_backend\b',line) for _,line in section['lines']):raise ValueError('У общего TCP-входа уже настроен сервер по умолчанию. Оставьте SNI fallback выключенным.')
            return section['name']
        def route(model,redirect=False):
            from .enterprise import http_route,tcp_route
            if model.get('tcp_frontend') and not redirect:return '    default_backend '+backend_name(model)+'\n'
            return tcp_route(model) if model.get('sni_routing') and not redirect else http_route(model,redirect)
        def attach(model,name,redirect=False):
            owned=next((s for s in claimed if s['name']==name),None)
            if owned:
                owned['redirects' if redirect else 'models'].append(model);return
            section=next(s for s in parsed if s['name']==name)
            # Inject before any request or routing rules, after bind/mode declarations.
            index=next((i for i,line in section['lines'] if re.match(r'\s*(?:http-request\s+(?:deny|allow|redirect|auth|tarpit|return|use-service)|use_backend|default_backend|redirect)\b',line) or model.get('sni_routing') and re.match(r'\s*tcp-request content accept\b',line)),section['lines'][-1][0]+1 if section['lines'] else section['start']+1)
            body=route(model,redirect)
            if section['mode']=='http':
                policy=''.join(line for line in body.splitlines(True) if not line.lstrip().startswith(('use_backend ','default_backend ')))
                choices=''.join(line for line in body.splitlines(True) if line.lstrip().startswith(('use_backend ','default_backend ')))
                # Insert policy before all HTTP request rules; choices before the first manual backend choice.
                policy_index=next((i for i,line in section['lines'] if re.match(r'\s*(?:http-request\s+(?:deny|allow|redirect|auth|tarpit|return|use-service)|redirect|use_backend|default_backend)\b',line)),index)
                if policy:add(policy_index,model,'redirect' if redirect else 'policy',policy)
                if choices:
                    choice_index=next((i for i,line in section['lines'] if re.match(r'\s*(?:use_backend|default_backend)\b',line)),section['lines'][-1][0]+1 if section['lines'] else section['start']+1)
                    add(choice_index,model,'route',choices)
            else:add(index,model,'redirect' if redirect else 'route',body)
            if model['tls_mode']=='terminate' and not redirect:
                for b in section['binds']:
                    if b['lo']<=model.get('listener_port',model['port'])<=b['hi']:
                        tokens=b['line'].split();existing=[tokens[i+1] for i,t in enumerate(tokens[:-1]) if t=='crt']
                        for certificate in model.get('certificates',[model['certificate']]):
                            path=str(self.certificate_path(certificate))
                            if path not in existing and str(Path(path).parent) not in existing:
                                from .certificate_info import metadata,overlap
                                incoming=metadata(self.engine,Path(path))
                                for reference in existing:
                                    file=Path(reference)
                                    if not file.is_absolute():
                                        crt_base=next((line.strip().split(None,1)[1] for line in base.splitlines() if line.strip().startswith('crt-base ')),'/etc/ssl/private');file=Path(crt_base)/file
                                    files=sorted(file.glob('*.pem')) if file.is_dir() else [file]
                                    for previous in files:
                                        if not previous.is_file():continue
                                        previous_info=metadata(self.engine,previous)
                                        if incoming['fingerprint']!=previous_info['fingerprint'] and incoming['key_algorithm']==previous_info['key_algorithm'] and any(overlap(a,d) for a in incoming['domains'] for d in previous_info['domains']):raise ValueError('Сертификат '+certificate+' пересекается с '+previous.name+' того же типа ключа на входе '+section['name']+'. HAProxy может выдать старый сертификат. Сначала замените используемый сертификат с резервной копией; новый дубликат не добавлен.')
                                tls_add.setdefault(b['index'],set()).add(path)
        active=[m for m in models if m['enabled']]
        for i,model in enumerate(active):
            if model.get('import_pool'):
                from .acl_import import attach as attach_acl
                attach_acl(self,base,parsed,model,add,models)
                continue
            http=PRESETS[model['protocol']][3]=='http'
            if model['tls_mode']=='terminate':self.certificate_check(model)
            for prior in active[:i]:
                if model.get('tcp_frontend') and model.get('tcp_frontend')==prior.get('tcp_frontend'):raise ValueError('Для TCP-входа уже задан основной сервис.')
                if prior['port']==model['port'] and overlaps(prior['bind_address'],model['bind_address']) and bool(model.get('sni_routing'))!=bool(prior.get('sni_routing')) and set(prior.get('domains') or [prior['domain']]) & set(model.get('domains') or [model['domain']]):raise ValueError('Домен уже занят сервисом «'+prior['name']+'» на порту '+str(model['port'])+'. На шаге проверки выберите замену существующей публикации или используйте другой домен.')
                if http and PRESETS[prior['protocol']][3]=='http' and prior['port']==model['port'] and overlaps(prior['bind_address'],model['bind_address']) and set(prior.get('domains') or [prior['domain']]) & set(model.get('domains') or [model['domain']]) and (prior['path']=='/' or model['path']=='/' or prior['path']==model['path'] or prior['path'].startswith(model['path']+'/') or model['path'].startswith(prior['path']+'/')):raise ValueError('Домен, порт и путь пересекаются с сервисом «'+prior['name']+'».')
                if model.get('sni_routing'):
                    sameport=prior['port']==model['port'] and overlaps(prior['bind_address'],model['bind_address'])
                    if sameport and prior.get('sni_routing') and set(prior['domains']) & set(model['domains']):raise ValueError('SNI-домен уже используется другой публикацией.')
                    if sameport and prior.get('sni_default') and model.get('sni_default'):raise ValueError('На одном порту может быть только один SNI fallback.')
            if http and model['path']=='/' and any(any(d in re.findall(r'(?i)\b[a-z0-9-]+(?:\.[a-z0-9-]+)+\b',line) for d in (model.get('domains') or [model['domain']])) for section in parsed+other if any(b['lo']<=model['port']<=b['hi'] and overlaps(model['bind_address'],b['host']) for b in section['binds']) for _,line in section['lines'] if re.match(r'\s*acl\s+\S+\s+hdr(?:_dom)?\(host\)',line)):
                raise ValueError('Домен '+model['domain']+' уже используется ручными правилами. Выберите новый домен или отдельный путь, например /app.')
            name=listener(model,model['port'],model['tls_mode']=='terminate')
            if http:
                attach(model,name)
                if model['redirect']:attach(model,listener(model,model['http_port'],False,True),True)
            elif model.get('sni_routing') or model.get('tcp_frontend'):
                attach(model,name)
                if model.get('redirect'):attach(model,listener(model,model['http_port'],False,True),True)
            else:next(s for s in claimed if s['name']==name)['models'].append(model)
            if warning_service_ids is None or model['id'] in warning_service_ids:
                if model['upstream_tls'] and not model['upstream_verify']:
                    warnings.append('«'+model['name']+'»: проверка сертификата внутреннего сервера отключена.')
                if model['path']!='/':
                    warnings.append('«'+model['name']+'»: путь '+model['path']+' имеет приоритет перед ручными маршрутами этого домена.')
        for spec in claimed:
            first=(spec['models'] or spec['redirects'])[0];http=spec['http'];bind_host='0.0.0.0' if spec['address']=='*' else spec['address']
            body='frontend '+spec['name']+'\n    bind '+address(bind_host,spec['port'])
            if spec['tls']:
                ordered=sorted(spec['models'],key=lambda m:not m.get('sni_default'))
                certs=list(dict.fromkeys(str(self.certificate_path(c)) for m in ordered for c in m.get('certificates',[m['certificate']])))
                body+=' ssl '+ ' '.join('crt '+c for c in certs)
                if http:body+=' alpn h2,http/1.1'
            body+='\n    mode '+('http' if http else 'tcp')+'\n    timeout client '+str(first.get('client_timeout',first['timeout']))+'s\n'
            if first.get('log_global'):body+='    log global\n'
            if http:
                policies = []
                choices = []
                for item, redirect in [(m, True) for m in spec['redirects']] + [(m, False) for m in spec['models']]:
                    rules = route(item, redirect).splitlines(keepends=True)
                    backend_rules = [line for line in rules if line.lstrip().startswith(('use_backend ', 'default_backend '))]
                    http_rules = [line for line in rules if line not in backend_rules]
                    if http_rules:
                        description = ('перенаправление HTTP-запросов' if item.get('http_action') == 'redirect'
                                       else 'перенаправление HTTP на HTTPS' if redirect
                                       else 'условия и обработка HTTP-запросов')
                        policies.append(labelled(item, description, ''.join(http_rules)))
                    if backend_rules:
                        choices.append(labelled(item, 'выбор группы серверов', ''.join(backend_rules)))
                body += ''.join(policies + choices)
            else:
                body+='    option tcplog\n'
                if first['protocol']=='rds' and first.get('rds_mode')=='token':
                    body+='    tcp-request inspect-delay 5s\n    tcp-request content accept if { req.rdp_cookie_cnt gt 0 }\n'
                if first.get('sni_routing'):
                    if not spec['tls']:body+='    tcp-request inspect-delay 5s\n'
                    for item in spec['models']:body+=route(item)
                    fallback=next((item for item in spec['models'] if item.get('sni_default')),None)
                    if fallback and fallback['allowed_ips']:
                        fetch='ssl_fc_sni' if spec['tls'] else 'req.ssl_sni'
                        known='acl_known_sni' if any(item.get('acl_prefix') for item in spec['models']) else 'st_known_sni'
                        body+='    acl '+known+' '+fetch+' -i '+' '.join(d for item in spec['models'] for d in item['domains'])+'\n'
                        body+='    tcp-request content reject if !'+known+' !{ src '+fallback['allowed_ips']+' }\n'
                    if not spec['tls']:body+='    tcp-request content accept if { req.ssl_hello_type 1 }\n'
                    if fallback:body+='    default_backend '+backend_name(fallback)+'\n'
                else:
                    if first['allowed_ips']:body+='    tcp-request connection reject unless { src '+first['allowed_ips']+' }\n'
                    body+='    default_backend '+backend_name(first)+'\n'
            tail.append(block(first['id'],'listener_'+str(spec['port']),labelled(first,'слушатель на порту '+str(spec['port']),body)))
        for model in models:
            body='# studio-model '+packed(model)+'\n'
            if model['enabled']:body+=self.backend(model)
            tail.append(block(model['id'],'model',labelled(model,'сохранённые настройки и внутренние серверы',body)))
        out=[]
        for index,line in enumerate(lines):
            out.extend(value for _,value in sorted(insertions.get(index,[]),key=lambda pair:pair[0]))
            if index in tls_add:
                rendered=line.rstrip('\r\n')+' '+ ' '.join('crt '+p for p in sorted(tls_add[index]))+'\n'
                out.append('    # studio-tls-base '+packed(dict(line=line,hash=hashlib.sha256(encode(rendered)).hexdigest()))+'\n');out.append(rendered)
            else:out.append(line)
        out.extend(value for _,value in sorted(insertions.get(len(lines),[]),key=lambda pair:pair[0]))
        # No separator is introduced: removing generated blocks restores baseline bytes exactly.
        if tail and out and not out[-1].endswith('\n'):raise ValueError('Последняя строка конфигурации должна завершаться переводом строки.')
        out.extend(tail)
        return encode(''.join(out)),warnings

    def backend(self,m):
        if m.get('import_pool'):return ''
        from .enterprise import backends
        return '' if m.get('http_action')=='redirect' else backends(self,m)

    def _backend_base(self,m):
        http=PRESETS[m['protocol']][3]=='http';mode='http' if http else 'tcp'
        s='backend '+backend_name(m)+'\n    mode '+mode+'\n    balance '+m['balance']+'\n    timeout connect 5s\n    timeout server '+str(m['timeout'])+'s\n    timeout tunnel '+str(m.get('tunnel_timeout',m['timeout']))+'s\n'
        if m['protocol']=='rds' and m.get('rds_mode')=='token':
            s+='    persist rdp-cookie\n'
        forwarded_port='%[ssl_fc,iif('+str(m['port'])+','+str(m['http_port'])+')]' if m.get('listener_port',m['port'])!=m['port'] else '%[dst_port]'
        if http:
            if m.get('cookie_name'):s+='    cookie '+m['cookie_name']+' insert nocache\n'
            if m.get('backend_forwardfor') and not m.get('forward_headers',True):s+='    option forwardfor\n'
            if m.get('forward_headers',True):s+='    option forwardfor\n    http-request set-header X-Forwarded-Proto '+'%[ssl_fc,iif(https,http)]'+'\n    http-request set-header X-Forwarded-Port '+forwarded_port+'\n    http-request set-header X-Forwarded-Host %[req.hdr(Host)]\n'
            if m['host_override']:s+='    http-request set-header Host '+m['host_override']+'\n'
            if m['strip_prefix']:s+='    http-request replace-path ^'+re.escape(m['path'])+'/?(.*)$ /\\1\n'
            if m['hsts']:s+='    http-response set-header Strict-Transport-Security max-age=31536000\n'
            if m['health']=='http':
                s+='    option httpchk\n    http-check send meth '+m.get('health_method','GET')+' uri '+m['health_path']+' ver HTTP/'+m.get('health_http_version','1.1')+(' hdr Host '+m.get('health_host',m['domain']) if m.get('health_host',m['domain']) else '')+'\n'
                status=m.get('health_status','2xx3xx')
                s+=('    http-check expect rstatus ^[23][0-9][0-9]$\n' if status=='2xx3xx' else '    http-check expect status '+status+'\n')
            if m.get('security_headers'):s+='    http-response set-header X-Frame-Options SAMEORIGIN\n    http-response set-header X-Content-Type-Options nosniff\n'
        if m['health']=='smtp':s+='    option smtpchk EHLO '+m.get('smtp_ehlo','haproxy-check')+'\n'
        if m.get('health_log'):s+='    option log-health-checks\n'
        ca=None
        if m['upstream_tls'] and m['upstream_verify'] or m.get('health_tls_verify'):
            ca=self.engine.settings.get('ca_bundle')
            if not ca or ca=='auto':ca=next((p for p in ('/etc/ssl/certs/ca-certificates.crt','/etc/pki/tls/certs/ca-bundle.crt') if Path(p).is_file()),None)
            if not ca or not Path(ca).is_file() or re.search(r'[\s#\\]',ca):raise ValueError('Для проверки TLS внутреннего сервера настройте ca_bundle или установите системные CA-сертификаты.')
        for i,server in enumerate(m['backends']):
            s+='    server '+server.get('name','node'+str(i+1))+' '+address(server['host'],server['port'])+' weight '+str(server['weight'])
            if server['backup']:s+=' backup'
            if m['health']!='none':s+=' check inter '+str(m['check_interval'])+'s fall '+str(m.get('check_fall',3))+' rise '+str(m.get('check_rise',2))
            if m['health']=='tls' and not m['upstream_tls']:
                s+=' check-ssl verify '+('required ca-file '+ca+' verifyhost '+m['health_tls_name']+' check-sni '+m['health_tls_name'] if m.get('health_tls_verify') else 'none')
            if m.get('health_send_proxy'):s+=' check-send-proxy'
            if m.get('cookie_name'):s+=' cookie '+server['cookie_value']
            if m['maxconn']:s+=' maxconn '+str(m['maxconn'])
            if m['proxy_protocol']:s+=' send-proxy-v2'
            if m['upstream_tls']:
                s+=' ssl verify '+('required ca-file '+ca if m['upstream_verify'] else 'none')
                if m.get('upstream_tls_version'):s+=' ssl-min-ver '+m['upstream_tls_version']+' ssl-max-ver '+m['upstream_tls_version']
                if m.get('upstream_sni',True) and m['upstream_name']:s+=' sni str('+m['upstream_name']+') check-sni '+m['upstream_name']+(' verifyhost '+m['upstream_name'] if m['upstream_verify'] else '')
            s+='\n'
        return s

    def preview(self,data,revision,action='upsert',probe=True):
        if self.engine.settings['read_only']:raise ValueError('Мастер недоступен в режиме наблюдения.')
        raw,actual=self.engine.snapshot()
        if revision!=actual:raise Conflict('Конфигурация изменилась. Обновите список сервисов.')
        if getattr(self.engine,'registry',None) and not getattr(self.engine,'group_preview',False):self.engine.registry.assert_current(actual)
        base,models=clean(raw);identifier=data.get('id') if isinstance(data,dict) else None
        if getattr(self.engine,'registry',None) and not getattr(self.engine,'group_preview',False) and self.engine.registry.revision()==actual:
            models=self.engine.registry.models(actual)
        existing=next((m for m in models if m['id']==identifier),None)
        if identifier and not existing:raise ValueError('Сервис не найден. Обновите список.')
        if action=='delete':
            if not existing:raise ValueError('Сервис не найден.')
            models=[m for m in models if m['id']!=identifier];summary=['Удалить публикацию «'+existing['name']+'». Внутренний сервер и сертификат не удаляются.']
        else:
            if action!='upsert':raise ValueError('Неизвестное действие.')
            data=dict(data)
            if existing and existing.get('acl_prefix'):
                data.setdefault('acl_prefix',existing['acl_prefix'])
                if data['acl_prefix']!=existing['acl_prefix']:raise ValueError('Переименование ACL выполняется через «Понятные имена в конфиге».')
            scoped_certificates=data.pop('set_certificates',None)
            scoped_notes=[]
            if scoped_certificates:
                from .publication_tls import select as select_publication_tls
                selection_raw=raw;selection_model=existing
                if existing:
                    prepared=self.normalize(data,identifier)
                    if set(prepared['domains'])!=set(existing.get('domains',[])):
                        # Validate the joint name/certificate intent before rendering a draft ACL.
                        if not isinstance(scoped_certificates,list) or not 1<=len(scoped_certificates)<=32:raise ValueError('Некорректный выбор сертификатов публикации.')
                        seen=set()
                        for row in scoped_certificates:
                            if not isinstance(row,dict) or row.get('domain') not in prepared['domains'] or row['domain'] in seen:raise ValueError('Изменение сертификата относится к неизвестному или повторяющемуся домену.')
                            names=row.get('certificates')
                            if not isinstance(names,list) or not 1<=len(names)<=4:raise ValueError('Выберите сертификат домена.')
                            for name in names:self.certificate_path(name)
                            self.certificate_check(dict(certificate=names[0],certificates=names,domains=[row['domain']]))
                            seen.add(row['domain'])
                        if prepared.get('import_pool'):
                            prepared['certificates']=list(dict.fromkeys(prepared.get('certificates',[])+[n for r in scoped_certificates if isinstance(r,dict) for n in r.get('certificates',[])]))
                        else:
                            from .registry import ownership
                            from .service_tls import Resolver
                            saved={r['domain']:r['certificates'] for r in ownership([existing],Resolver(self.engine,raw))[existing['id']]}
                            saved.update({r['domain']:r['certificates'] for r in scoped_certificates if isinstance(r,dict)})
                            prepared['certificate_assignments']=[dict(domain=d,certificates=saved[d]) for d in prepared['domains'] if saved.get(d)]
                            prepared['certificates']=list(dict.fromkeys(prepared.get('certificates',[])+[n for r in prepared['certificate_assignments'] for n in r['certificates']]))
                        staged_models=[prepared if m['id']==identifier else m for m in models]
                        selection_raw,_=self.render(base,staged_models,probe=False)
                        selection_model=next(m for m in clean(selection_raw)[1] if m['id']==identifier)
                staged,assignments,scoped_notes=select_publication_tls(self,selection_raw,selection_model,scoped_certificates)
                base,models=clean(staged)
                updated=next(m for m in models if m['id']==identifier)
                data.update(certificate=updated['certificate'],certificates=updated.get('certificates',[]),certificate_assignments=assignments)
                assignment_map={r['domain']:r['certificates'] for r in assignments}
                for row in data.get('domain_bindings',[]):
                    selected={n for d in row['domains'] for n in assignment_map.get(d,[row['certificate']])}
                    if len(selected)!=1:raise ValueError('Разделите домены с разными сертификатами на отдельные строки таблицы.')
                    row['certificate']=next(iter(selected))
            import_changes=data.pop('import_changes',None)
            selected_certificates=data.pop('keep_certificates',None)
            if data.get('tls_mode',existing.get('tls_mode') if existing else '')!='terminate':selected_certificates=None
            if selected_certificates is not None and existing and not existing.get('import_pool'):
                if not isinstance(selected_certificates,list) or not selected_certificates:raise ValueError('Оставьте хотя бы один сертификат TLS-службы.')
                owned=[n for n in existing.get('certificates',[existing.get('certificate')]) if n in selected_certificates]
                if not owned:
                    from .certificate_info import metadata
                    owned=[]
                    for name in selected_certificates:
                        info=metadata(self.engine,self.certificate_path(name))
                        if info['readable'] and not info['expired'] and not info['not_yet_valid']:owned.append(name)
                if not owned:raise ValueError('Выберите действующий сертификат TLS-службы.')
                data['certificate']=existing['certificate'] if existing.get('certificate') in owned else owned[0];data['certificates']=owned
            certificate_additions=data.pop('add_certificates',[])
            certificate_notes=list(scoped_notes)
            if certificate_additions:
                from .bind_certificates import attach
                if not existing:raise ValueError('Сначала создайте публикацию.')
                base,certificate_notes=attach(self,base,existing,certificate_additions)
            affected=[]
            if import_changes and not (existing and existing.get('import_pool')):raise ValueError('Настройки общего пула доступны только импортированной публикации.')
            if existing and 'rdweb_client' not in existing and data.get('rdweb_client')==('standard' if data.get('protocol')=='rdweb' else 'none'):data.pop('rdweb_client')
            if not existing:
                data.setdefault('naming','readable')
                if not data.get('acl_prefix'):
                    from .naming import allocate_acl
                    taken={p for text in [base]+[decode(f.read_bytes()) for f in self.engine.config_files()[1:]] for p in re.findall(r'(?m)^\s*acl\s+(\S+)',text)}|{m['acl_prefix'] for m in models if m.get('acl_prefix')}
                    data['acl_prefix']=allocate_acl(data,taken)
            if existing and existing.get('import_pool'):
                allowed={'exchange_label','import_paths','service_type_override','import_domain_template','name','domain','aliases','domains','sni_domains','enabled','id','update_public_url'}
                if scoped_certificates:allowed.update({'certificate_assignments','certificate','certificates'})
                for key,value in data.items():
                    if key=='backends':
                        from .acl_import import pool_servers
                        current_pool=next((s for s in bindings(base) if s['type']=='backend' and s['name']==existing['import_pool']),None)
                        if not current_pool or value!=pool_servers(current_pool):raise ValueError('Изменяйте серверы через редактор общего пула.')
                        continue
                    if key not in allowed and key in existing and value!=existing[key]:raise ValueError('Для ACL-публикации используйте поля доменов, путей и параметров общего backend. TLS-вход и сложные политики меняются в конфигурации frontend.')
            if import_changes:
                from .resources import Resources
                pool=next((p for p in Resources(self.engine).backends()['backends'] if p['name']==existing['import_pool']),None)
                if not pool or pool.get('edit_blocked',pool['blocked']):raise ValueError(pool.get('edit_blocked',pool['blocked']) if pool else 'Общий backend не найден.')
                from .import_settings import patch as patch_import
                base,affected=patch_import(base,existing,import_changes,models)
            if existing and not scoped_certificates and data.get('certificate_assignments')!=existing.get('certificate_assignments'):raise ValueError('Изменяйте привязки через выбор сертификата домена публикации.')
            model=self.normalize(data,identifier or secrets.token_hex(8))
            from .domain_bindings import reconcile
            reconciled,notes=reconcile(self,raw,existing,model)
            certificate_notes+=notes
            if reconciled!=raw:base,models=clean(reconciled)
            if existing and existing.get('import_pool'):
                from .acl_import import pool_servers
                model['backends']=[dict(next((old for old in existing['backends'] if old['name']==row['name']),{}),**row) for row in pool_servers(next(s for s in bindings(base) if s['type']=='backend' and s['name']==existing['import_pool']))] if import_changes else existing['backends']
            models=[model if m['id']==model['id'] else m for m in models] if existing else models+[model]
            from .service_types import classify
            label=classify(model,bindings(base),self.engine.settings)['label']
            summary=[('Изменить' if existing else 'Опубликовать')+' «'+model['name']+'»: '+label+'.',('Домен '+model['domain']+model['path']+', ' if model['domain'] else '')+'внешний TCP-порт '+str(model['port'])+'.','Серверы: '+', '.join(address(s['host'],s['port']) for s in model['backends'])+'.']
            summary+=certificate_notes
            if import_changes:summary.append('Изменить параметры общего backend '+model['import_pool']+'. Связанные публикации: '+', '.join(affected)+'. Изменение затронет также ручные маршруты и default_backend, использующие этот пул.')
            if not model['enabled']:summary.append('Публикация будет выключена. Её порт и маршруты не активируются.')
            if model['redirect']:summary.append('HTTP на порту '+str(model['http_port'])+' → HTTPS на порту '+str(model['port'])+'.')
        owned=[b for section in bindings(decode(raw)) if section['name'].startswith('studio_fe_') for b in section['binds']]
        if action!='delete' and existing:
            from .naming import changes,references
            base=references(base,changes(existing,model))
        warning_service_ids={model['id']} if action!='delete' else set()
        candidate,warnings=self.render(base,models,probe,owned,warning_service_ids=warning_service_ids)
        from .tls_selection import select as select_certificates,cleanup as cleanup_certificates
        if action!='delete' and selected_certificates is not None:
            candidate,notes=select_certificates(self,candidate,model['id'],selected_certificates);warnings+=notes
        if not getattr(self.engine,'group_preview',False):
            candidate,notes=cleanup_certificates(self,raw,candidate);warnings+=notes
        checked=self.engine.validate(candidate)
        checked['baseline']=self.engine.validate(raw)
        import difflib
        checked.update(changed=candidate!=raw,diff=''.join(difflib.unified_diff(mask(raw)[0].splitlines(True),mask(candidate)[0].splitlines(True),fromfile='Текущая версия',tofile='Мастер публикации')),summary=summary,warnings=list(dict.fromkeys(warnings))+['Проверьте DNS и доступность внешнего порта в сети или у провайдера.'])
        if action!='delete':
            if existing:
                from .naming import changes
                renamed=changes(existing,model)
                checked['summary'] += [old+' → '+new for old,new in renamed.items()]
                if renamed or [s.get('name') for s in existing['backends']]!=[s.get('name') for s in model['backends']]:checked['warnings'].append('Меняются технические имена. Проверьте внешние скрипты, метрики, Runtime API и server-state, использующие старые имена.')
            if model['protocol']=='rdwebproxy':
                access=model.get('rdweb_access','both')
                checked['summary'].append('Интерфейсы RD Web: '+{'both':'обычный и HTML5; выбор стартовой страницы не закрывает второй интерфейс.','standard':'только обычный RD Web; /RDWeb/webclient получает 403.','html5':'только HTML5; /RDWeb/Pages получает 403.'}[access])
                if access!='both':checked['warnings'].append('Ограничение интерфейса действует по HTTP-пути. Проверьте вход, SSO и смену пароля: настроенные в IIS зависимости могут использовать закрытую страницу. Общие Feed/RPC/Gateway-пути сохраняются; это не замена авторизации Windows.')
            if model['protocol'] in ('rdgateway','rdweb'):
                gateway=model['protocol']=='rdgateway'
                from .rdweb import path as portal_path
                checked['summary'].append('Windows '+('RD Gateway: RDP через HTTPS, TCP/443.' if gateway else 'RD Web Access: откройте '+portal_path(model)+' на опубликованном домене.'))
                if gateway and portal_path(model):checked['summary'].append('Страница RD Web на общем домене: '+portal_path(model))
                checked['warnings'].append('TLS передаётся до Windows без расшифровки. Сертификат Windows должен покрывать публичное имя; роли, коллекции, NLA и политики доступа настраиваются на Windows.')
                if model.get('sni_routing'):checked['warnings'].append('На общем 443 клиенты должны отправлять SNI. Для клиента без SNI нужен отдельный IP/порт или согласованный fallback; существующий fallback не заменяется.')
                if gateway:
                    checked['warnings'].append('UDP/3391 не публикуется этим шаблоном. Для UDP-транспорта RD Gateway нужен отдельный NAT/балансировщик. Прямой RDP/3389 наружу этот шаблон не открывает.')
                    if len(model['backends'])>1 and model['balance']!='source':checked['warnings'].append('Для нескольких RD Gateway рекомендуется балансировка по IP клиента: связанные TCP/RPC-подключения должны попадать на один сервер.')
                else:checked['warnings'].append('Портал RD Web не заменяет RD Gateway. Если обе роли находятся на одном сервере под одним доменом, используйте одну публикацию RD Gateway вместо дублирующей публикации RD Web.')
            if model['protocol']=='rds':
                token=model['rds_mode']=='token'
                checked['summary'].append('RDS: '+('токенная маршрутизация брокера (msts) на Session Host.' if token else 'прозрачный вход на RDP-порт брокера / redirector.'))
                checked['warnings'].append('На Windows включите token redirection и отключите IP address redirection; в пуле должны быть все реальные IPv4 и RDP-порты серверов назначения.' if token else 'При IP-перенаправлении клиент должен иметь доступ к адресам Session Host. Для внешнего доступа используйте RD Gateway или токенный режим.')
                checked['warnings'].append('Используйте RDP-файл нужной коллекции из RD Web; HAProxy сохраняет loadbalanceinfo и не настраивает роли Windows.')
            if model.get('naming')=='readable':
                from .naming import names as pool_names
                if pool_names(model):checked['summary'].append('Имена backend: '+', '.join(pool_names(model))+'.')
                if model['backends']:checked['summary'].append('Имена серверов: '+', '.join(s['name'] for s in model['backends'])+'.')
            if model.get('aliases'):checked['summary'].append('Дополнительные домены: '+', '.join(model['aliases'])+'.')
            if model.get('sni_routing'):checked['summary'].append('Общий TLS-порт, маршрутизация по SNI: '+', '.join(model['domains'])+'.')
            if model.get('routes'):checked['summary'].append('Маршруты по путям: '+str(len(model['routes']))+'; запрещённые пути отвечают 403.')
        draft=dict(raw=candidate,revision=revision,reason='service:'+action)
        if action!='delete':
            from .selfpublish import prepare
            change=prepare(self.engine,model,data)
            if change:
                draft['studio_origin']=change
                checked['changed']=True
                checked['summary'].append('После успешного применения public_url → '+change['origin']+'. Войдите по новому адресу; старый адрес больше не принимается.')
        from .service_types import type_only_change
        if not draft.get('studio_origin') and type_only_change(raw,candidate):
            draft['metadata_only']=True
            checked['metadata_only']=True
            checked['summary'].append('Уточнение типа: маршрутизация не меняется, перезагрузка HAProxy не требуется.')
        return checked,draft

    def preview_names(self,revision):
        if self.engine.settings['read_only']:raise ValueError('Переименование недоступно в режиме наблюдения.')
        raw,actual=self.engine.snapshot()
        if revision!=actual:raise Conflict('Конфигурация изменилась. Обновите список сервисов.')
        from .naming import migrate
        base,models=clean(raw);base,models,mapping=migrate(self,base,models)
        candidate,warnings=self.render(base,models,probe=False);checked=self.engine.validate(candidate)
        import difflib
        checked.update(changed=candidate!=raw,diff=''.join(difflib.unified_diff(mask(raw)[0].splitlines(True),mask(candidate)[0].splitlines(True),fromfile='Текущие имена',tofile='Понятные имена')),summary=[old+' → '+new for old,new in mapping.items()],warnings=warnings+['Имена серверов также станут понятными. Адреса, порты, проверки и cookie остаются прежними. Внешние скрипты, метрики, Runtime API и server-state могут ссылаться на старые имена: учтите переименование перед применением.'])
        return checked,dict(raw=candidate,revision=revision,reason='service:rename')

    def connectivity(self,data):
        identifier=data.get('id') or secrets.token_hex(8);model=self.normalize(data,identifier);results=[]
        from concurrent.futures import ThreadPoolExecutor
        def check(server):
            try:
                with socket.create_connection((server['host'],server['port']),timeout=3):pass
                return dict(host=server['host'],port=server['port'],ok=True,message='TCP-подключение установлено.')
            except OSError:return dict(host=server['host'],port=server['port'],ok=False,message='Нет TCP-подключения. Проверьте адрес, порт и firewall внутреннего сервера.')
        with ThreadPoolExecutor(max_workers=4) as pool:results=list(pool.map(check,model['backends']))
        return dict(results=results,note='TCP-проверка не подтверждает учётные записи, готовность приложения или корректность TLS. Проверки HAProxy продолжат следить за сервером после публикации.')
