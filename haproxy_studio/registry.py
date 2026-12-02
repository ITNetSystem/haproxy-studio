"""Transactional SQLite publication registry; compiled config remains self-describing."""
import json
from pathlib import Path
import sqlite3
from .core import Conflict


def ownership(models,resolver):
    result={}
    for model in models:
        report=resolver.model(model);rows=[]
        explicit={r['domain']:r['certificates'] for r in model.get('certificate_assignments',[])}
        native={d:[r['certificate']] for r in model.get('domain_bindings',[]) for d in r['domains'] if r.get('certificate') and 'https' in r['services']}
        domains=model.get('domains',[])
        if not domains and model['tls_mode']=='terminate' and not model.get('import_pool'):
            domains=[''];explicit.setdefault('',model.get('certificates') or [model['certificate']])
        for domain in domains:
            reports=[r for r in report['rows'] if r['domain']==domain]
            choices={c['name']:c for r in reports for c in r['certificates']}
            declared=explicit.get(domain,native.get(domain))
            certs=list(declared) if declared is not None else list(choices)
            status='declared' if declared is not None else 'inferred'
            if declared is None:
                fingerprints={(c.get('key_algorithm'),c.get('fingerprint') or c.get('path')) for c in choices.values()}
                algorithms=[a for a,_ in fingerprints]
                if len(algorithms)!=len(set(algorithms)):certs=[];status='ambiguous'
            rows.append(dict(domain=domain,protocol=model['protocol'],port=model['port'],certificates=certs if model['tls_mode']=='terminate' else [],status=status,mode=model['tls_mode']))
        result[model['id']]=rows
    return result

class Registry:
    def __init__(self,engine):self.engine=engine;self.path=engine.state/'publications.sqlite3'
    def connect(self):
        db=sqlite3.connect(str(self.path),timeout=15);self.path.chmod(0o600)
        db.execute('PRAGMA foreign_keys=ON');db.execute('PRAGMA synchronous=FULL')
        version=db.execute('PRAGMA user_version').fetchone()[0]
        if version>1:db.close();raise ValueError('Реестр создан более новой версией Studio. Не понижайте версию без восстановления резервной копии.')
        db.executescript('CREATE TABLE IF NOT EXISTS configuration (id INTEGER PRIMARY KEY CHECK(id=1), revision TEXT NOT NULL, compiled BLOB NOT NULL); CREATE TABLE IF NOT EXISTS publications (id TEXT PRIMARY KEY, model TEXT NOT NULL); CREATE TABLE IF NOT EXISTS domain_bindings (publication TEXT NOT NULL REFERENCES publications(id) ON DELETE CASCADE, domain TEXT NOT NULL, protocol TEXT NOT NULL, port INTEGER NOT NULL, certificates TEXT NOT NULL, status TEXT NOT NULL, mode TEXT NOT NULL, PRIMARY KEY(publication,domain,protocol,port)); CREATE TABLE IF NOT EXISTS listeners (id TEXT PRIMARY KEY, definition TEXT NOT NULL); CREATE TABLE IF NOT EXISTS publication_listeners (publication TEXT NOT NULL REFERENCES publications(id) ON DELETE CASCADE, listener TEXT NOT NULL REFERENCES listeners(id) ON DELETE CASCADE, PRIMARY KEY(publication,listener)); PRAGMA user_version=1;')
        return db
    def revision(self):
        if not self.path.exists():return None
        with self.connect() as db:
            row=db.execute('SELECT revision FROM configuration WHERE id=1').fetchone();return row[0] if row else None
    def assert_current(self,revision):
        current=self.revision()
        if current and current!=revision:raise Conflict('Конфиг изменён вне реестра Studio. Обновите «Сервисы» и подтвердите синхронизацию текущего конфига перед изменениями.')
    def plan(self,raw,files=None):
        from .services import clean
        from .service_tls import Resolver
        _,models=clean(raw)
        extra=b''.join((files or {}).get(str(f),f.read_bytes())+b'\n' for f in self.engine.config_files()[1:])
        return models,ownership(models,Resolver(self.engine,raw+b'\n'+extra))
    def commit(self,raw,revision,plan=None):
        models,links=plan or self.plan(raw)
        from .services import bindings,overlaps,PRESETS
        from .core import decode
        from .service_tls import Resolver
        extra=b''.join(f.read_bytes()+b'\n' for f in self.engine.config_files()[1:])
        parsed=bindings(decode(raw+b'\n'+extra));resolver=Resolver(self.engine,raw+b'\n'+extra)
        listeners={s['name']:dict(name=s['name'],mode=s['mode'],bindings=[dict(address=b['host'],port=b['lo'],tls=b['tls']) for b in s['binds']]) for s in parsed if s['binds']}
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE');db.execute('DELETE FROM domain_bindings');db.execute('DELETE FROM publications');db.execute('DELETE FROM listeners')
            for name,value in listeners.items():db.execute('INSERT INTO listeners VALUES (?,?)',(name,json.dumps(value)))
            for m in models:
                db.execute('INSERT INTO publications VALUES (?,?)',(m['id'],json.dumps(m,ensure_ascii=False)))
                actual={r['frontend'] for r in resolver.model(m).get('bindings',[])}
                actual.update(n for n in (m.get('https_frontend'),m.get('tcp_frontend'),m.get('import_acl',{}).get('frontend')) if n)
                if not actual:
                    actual.update(s['name'] for s in parsed if s['name'] in listeners and s['mode']==PRESETS[m['protocol']][3] and any(b['lo']<=m['port']<=b['hi'] and overlaps(b['host'],m['bind_address']) and b['tls']==(m['tls_mode']=='terminate') for b in s['binds']))
                for name in actual.intersection(listeners):db.execute('INSERT INTO publication_listeners VALUES (?,?)',(m['id'],name))
                for r in links[m['id']]:db.execute('INSERT INTO domain_bindings VALUES (?,?,?,?,?,?,?)',(m['id'],r['domain'],r['protocol'],r['port'],json.dumps(r['certificates']),r['status'],r['mode']))
            db.execute('INSERT OR REPLACE INTO configuration VALUES (1,?,?)',(revision,raw))
    def inspect(self,raw,revision,observed):
        with self.engine.lock:
            current=self.revision()
            if not current:self.commit(raw,revision);current=revision
            stale=current!=revision
            if stale:return dict(revision=current,current_revision=revision,stale=True,storage='SQLite'),observed
            with self.connect() as db:
                links={row[0]:[] for row in db.execute('SELECT id FROM publications')}
                for i,d,p,port,certs,status,mode in db.execute('SELECT * FROM domain_bindings ORDER BY rowid'):links.setdefault(i,[]).append(dict(domain=d,protocol=p,port=port,certificates=json.loads(certs),status=status,mode=mode))
            return dict(revision=current,current_revision=revision,stale=False,storage='SQLite'),links
    def adopt(self,revision):
        with self.engine.lock:
            raw,actual=self.engine.snapshot()
            if revision!=actual:raise Conflict('Конфиг изменился. Обновите список перед синхронизацией.')
            plan=self.plan(raw)
            if self.engine.snapshot()[1]!=actual:raise Conflict('Конфиг изменился во время анализа.')
            self.commit(raw,actual,plan);self.engine.audit('registry-sync',revision=actual)
        return dict(ok=True,message='Реестр синхронизирован с текущим конфигом. Конфигурация и HAProxy не изменены.')
    def backup(self,directory):
        if not self.path.exists():return
        destination=Path(directory)/self.path.name
        with self.connect() as source,sqlite3.connect(str(destination)) as target:source.backup(target)
        destination.chmod(0o600)
    def models(self,revision):
        self.assert_current(revision)
        with self.connect() as db:return [json.loads(row[0]) for row in db.execute('SELECT model FROM publications ORDER BY rowid')]
