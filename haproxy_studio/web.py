from contextlib import ExitStack
import errno
import hashlib
import hmac
import http.cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import mimetypes
import os
from pathlib import Path
import secrets
import ssl
import subprocess
import tempfile
import threading
import time
from urllib.parse import urlsplit
from . import __version__
from .core import Engine, Conflict, mask
from .resources import Resources
from .accounts import Accounts
from .settings import backup_https_origin, load, studio_proxy_host
from .startup import diagnostics, notify_ready
from .services import ServiceManager
from .certificates import upload as upload_certificate

STATIC = Path(__file__).parent / 'static'

class Application:
    def __init__(self, settings):
        self.settings = settings
        self.engine = Engine(settings)
        from .registry import Registry
        self.engine.registry = Registry(self.engine)
        self.services = ServiceManager(self.engine)
        self.resources = Resources(self.engine)
        self.sessions, self.drafts, self.failures = {}, {}, []
        self.lock = threading.RLock()
        self.direct_server = None
        self.proxy_server = None
        auth = self.engine.state / 'auth.json'
        if not auth.exists():
            self.reset_password()
        self.accounts = Accounts(self.engine.state)

    def update_direct_service(self, value):
        if self.settings['read_only']:
            raise PermissionError('Включите режим управления для изменения сервиса.')
        if not self.direct_server:
            raise ValueError('Прямой HTTPS-слушатель Studio недоступен.')
        name = value.get('name')
        if not isinstance(name, str) or not 1 <= len(name.strip()) <= 80 or not name.isprintable():
            raise ValueError('Введите название сервиса длиной от 1 до 80 символов.')
        path = self.settings.get('_config_path')
        if not path:
            raise ValueError('Для сохранения изменений требуется файл настроек Studio.')
        path = Path(path)
        with self.engine.lock:
            raw = path.read_bytes()
            config = json.loads(raw)
            keys = ('bind', 'port', 'public_url', 'tls_cert', 'tls_key', 'studio_name', 'studio_certificate_label')
            if any(config.get(key, self.settings.get(key)) != self.settings.get(key) for key in keys):
                raise Conflict('Настройки Studio изменились на диске. Перезапустите панель.')
            updates = {'studio_name': name.strip()}
            if value.get('certificate'):
                source = self.services.certificate_path(value['certificate'])
                with tempfile.NamedTemporaryFile(prefix='studio-https-', suffix='.pem', dir=self.engine.state, delete=False) as copy:
                    copy.write(source.read_bytes())
                certificate = Path(copy.name)
                try:
                    context = self.direct_server.certificate_context(certificate, certificate)
                    host = urlsplit(backup_https_origin(self.settings) or self.settings['public_url']).hostname
                    try:
                        ipaddress.ip_address(host)
                        match = '-verify_ip'
                    except ValueError:
                        match = '-verify_hostname'
                    checked = self.engine.command(['openssl', 'verify', '-partial_chain', '-trusted', str(certificate),
                                                   '-purpose', 'sslserver', match, host, str(certificate)])
                    if checked.returncode:
                        raise ValueError(f'Сертификат прямого HTTPS должен быть действующим и покрывать {host}.')
                    updates.update(tls_cert=str(certificate), tls_key=str(certificate), studio_certificate_label=source.name)
                    self.save_direct_settings(path, raw, config, updates)
                except ssl.SSLError as error:
                    certificate.unlink(missing_ok=True)
                    raise ValueError('PEM должен содержать сертификат и подходящий приватный ключ.') from error
                except (Conflict, OSError, ValueError, subprocess.SubprocessError):
                    if json.loads(path.read_bytes()).get('tls_cert') != str(certificate):
                        certificate.unlink(missing_ok=True)
                    raise
                self.direct_server.context = context
            else:
                self.save_direct_settings(path, raw, config, updates)
            self.engine.audit('studio-direct-update', name=updates['studio_name'])
        return dict(ok=True, message='Настройки сервиса HAProxy Studio сохранены.')

    def save_direct_settings(self, path, raw, config, updates):
        if path.read_bytes() != raw:
            raise Conflict('Настройки Studio изменились во время проверки.')
        config.update(updates)
        self.engine.atomic_write((json.dumps(config, ensure_ascii=False, indent=2) + '\n').encode(), path)
        self.settings.update(updates)

    def remove_generated_https(self, via_proxy, confirmed):
        from .selfpublish import generated_certificate_files, managed_proxy_publication, probe

        if self.settings['read_only'] or not via_proxy:
            raise PermissionError('Войдите администратором через HTTPS-публикацию HAProxy.')
        if confirmed is not True:
            raise ValueError('Подтвердите отключение прямого HTTPS и удаление сертификата.')
        with self.engine.lock:
            files = generated_certificate_files(self.engine)
            if not files or not self.direct_server or not managed_proxy_publication(self.engine):
                raise ValueError('Нужны сгенерированный сертификат и действующая публикация Studio через HAProxy.')
            if any(self.resources.certificate_references(str(file.resolve())) for file in files):
                raise ValueError('Файлы прямого HTTPS используются в конфигурации HAProxy.')
            path = self.settings.get('_config_path')
            if not path:
                raise ValueError('Для отключения прямого HTTPS требуется файл настроек Studio.')
            path = Path(path)
            raw = path.read_bytes()
            config = json.loads(raw)
            keys = ('bind', 'port', 'public_url', 'base_path', 'tls_cert', 'tls_key')
            if any(config.get(key, self.settings[key]) != self.settings[key] for key in keys):
                raise Conflict('Настройки Studio изменились на диске. Перезапустите панель.')
            probe(self.engine)
            if path.read_bytes() != raw:
                raise Conflict('Настройки Studio изменились во время проверки.')
            config['bind'] = '127.0.0.1'
            for key in ('tls_cert', 'tls_key', 'studio_certificate_label', 'backup_https'):
                config.pop(key, None)
            self.engine.atomic_write((json.dumps(config, ensure_ascii=False, indent=2) + '\n').encode(), path)
            self.settings['bind'] = config['bind']
            for key in ('tls_cert', 'tls_key', 'studio_certificate_label', 'backup_https'):
                self.settings.pop(key, None)
            self.direct_server.shutdown()
            self.direct_server.server_close()
            self.direct_server = None
            for file in files:
                file.unlink(missing_ok=True)
            try:
                files[0].parent.rmdir()
            except OSError as error:
                if error.errno not in (errno.ENOENT, errno.ENOTEMPTY):
                    raise
            self.engine.audit('studio-generated-certificate-deleted')
        return dict(ok=True, message='Прямой HTTPS отключён. Сгенерированный сертификат и ключ удалены.')

    def reset_password(self):
        password, salt = secrets.token_urlsafe(24), secrets.token_bytes(16)
        value = dict(salt=salt.hex(), digest=hashlib.pbkdf2_hmac('sha256', password.encode(), salt, 310000).hex())
        for name, content in [('auth.json', json.dumps(value)), ('initial-password', password + '\n')]:
            file = self.engine.state / name
            fd = os.open(file, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600)
            with os.fdopen(fd, 'w') as stream:
                stream.write(content)
            file.chmod(0o600)
        if hasattr(self, "accounts"):
            self.accounts.recover_admin(password)
        self.sessions.clear()
        self.drafts.clear()

    def store_draft(self, checked, draft, session_key):
        with self.lock:
            now = time.time()
            for old in [k for k, v in self.drafts.items() if v['expires'] < now or v['session'] == session_key]:
                self.drafts.pop(old, None)
            if checked['ok'] and checked['changed']:
                token = secrets.token_urlsafe(32)
                draft.update(session=session_key, expires=now + 600)
                self.drafts[token] = draft
                checked['token'] = token
        return checked

    def handler(self):
        app = self
        base = self.settings['base_path']
        class Handler(BaseHTTPRequestHandler):
            server_version = 'HAProxyStudio'
            sys_version = ''
            def log_message(self, *_):
                pass
            def reply(self, status, data, kind='application/json; charset=utf-8', cookie=None):
                payload = json.dumps(data).encode() if isinstance(data, (dict, list)) else data
                self.send_response(status)
                for key, value in {
                    'Content-Type': kind, 'Content-Length': str(len(payload)),
                    'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff',
                    'X-Frame-Options': 'DENY', 'Referrer-Policy': 'no-referrer',
                    'Content-Security-Policy': "default-src 'self'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
                }.items():
                    self.send_header(key, value)
                if cookie:
                    self.send_header('Set-Cookie', cookie)
                self.end_headers()
                self.wfile.write(payload)
            def request_origin(self):
                host = self.headers.get('Host')
                public = app.settings['public_url']
                if host == urlsplit(public).netloc:
                    return public
                if self.server is app.direct_server:
                    backup = backup_https_origin(app.settings)
                    if backup and host == urlsplit(backup).netloc:
                        return backup
                return None

            def session(self, origin):
                cookie = http.cookies.SimpleCookie()
                try:
                    cookie.load(self.headers.get('Cookie', ''))
                    key = cookie['studio_session'].value
                except (KeyError, http.cookies.CookieError):
                    return None, None
                with app.lock:
                    value = app.sessions.get(key)
                    if value and value['origin'] != origin:
                        return None, None
                    user = app.accounts.get(value['user']['id']) if value else None
                    if value and value['expires'] > time.time() and user and user['enabled'] and user['generation'] == value['user']['generation']:
                        value['user'] = user
                        return key, value
                    app.sessions.pop(key, None)
                return None, None
            def data(self):
                if self.headers.get('Transfer-Encoding'):
                    raise ValueError('Неподдерживаемый формат запроса.')
                length = int(self.headers.get('Content-Length', '0'))
                if length < 0 or length > 2 * 1024 * 1024:
                    raise ValueError('Максимальный размер запроса — 2 МБ.')
                if self.headers.get_content_type() != 'application/json':
                    raise ValueError('Ожидается JSON.')
                value = json.loads(self.rfile.read(length))
                if not isinstance(value, dict):
                    raise ValueError('Ожидается JSON-объект.')
                return value
            def guarded(self, operation):
                try:
                    operation()
                except (BrokenPipeError, ConnectionResetError):
                    return
                except PermissionError as error:
                    self.reply(403, dict(error=str(error)))
                except Conflict as error:
                    self.reply(409, dict(error=str(error)))
                except (ValueError, TypeError, KeyError) as error:
                    self.reply(400, dict(error=str(error)[:1000]))
                except (OSError, subprocess.SubprocessError):
                    self.reply(503, dict(error='Операция не завершена. Проверьте настройки установки и состояние службы.'))
            def via_studio_proxy(self):
                return (self.server is app.proxy_server
                        and self.client_address[0]=='127.0.0.1'
                        and self.headers.get('X-Forwarded-Proto')=='https')

            def do_GET(self):
                self.guarded(self.get)
            def get(self):
                path = urlsplit(self.path).path
                if path == base + '/api/health':
                    return self.reply(200, dict(ok=True))
                origin = self.request_origin()
                if origin is None:
                    return self.reply(403, dict(error='Адрес не совпадает с настроенным адресом Studio.'))
                if base and path == base:
                    query=urlsplit(self.path).query
                    self.send_response(302)
                    self.send_header('Location',base+'/' + ('?'+query if query else ''))
                    self.send_header('Content-Length','0')
                    self.send_header('Cache-Control','no-store')
                    self.end_headers()
                    return
                key, session = self.session(origin)
                if path == base + '/api/session':
                    return self.reply(200, dict(authenticated=bool(session), csrf=session['csrf'] if session else None, user=session['user'] if session else None))
                if path.startswith(base + '/api/'):
                    if not session:
                        return self.reply(401, dict(error='Войдите в панель.'))
                    readonly = app.settings['read_only'] or session['user']['role'] != 'admin'
                    if path == base + '/api/users':
                        if session['user']['role'] != 'admin':
                            raise PermissionError('Требуется администратор.')
                        return self.reply(200, dict(users=app.accounts.list()))
                    if path == base + '/api/account':
                        return self.reply(200, dict(user=session['user']))
                    if path == base + '/api/backends':
                        return self.reply(200, app.resources.backends(readonly))
                    if path == base + '/api/services':
                        native_observer = app.settings['read_only'] and app.settings.get('_config_path') == '/etc/haproxy-studio/config.json'
                        return self.reply(200, dict(app.services.catalog(), read_only=readonly, native_observer=native_observer))
                    if path == base + '/api/overview':
                        return self.reply(200, dict(app.engine.overview(), read_only=readonly))
                    if path == base + '/api/config':
                        raw, revision = app.engine.snapshot()
                        return self.reply(200, dict(content=mask(raw)[0], revision=revision, read_only=readonly, path=str(app.engine.config)))
                    if path == base + '/api/history':
                        return self.reply(200, app.engine.history())
                    if path == base + '/api/certificates':
                        result = app.resources.certificates(readonly)
                        if result.get('studio_https'):
                            from .selfpublish import generated_certificate_files, managed_proxy_publication
                            generated = bool(generated_certificate_files(app.engine))
                            result['studio_https'].update(generated=generated,
                                can_delete=generated and not readonly and self.via_studio_proxy()
                                and managed_proxy_publication(app.engine))
                        return self.reply(200, result)
                    return self.reply(404, dict(error='Раздел не найден.'))
                suffix = path[len(base):] if path.startswith(base) else None
                names = {'/': 'index.html', '/app.js': 'app.js', '/style.css': 'style.css', '/manrope.ttf': 'manrope.ttf', '/manrope-OFL.txt': 'manrope-OFL.txt', '/preserve.js': 'preserve.js', '/import.js': 'import.js', '/services.js': 'services.js', '/certificate-upload.js': 'certificate-upload.js', '/publication-domains.js': 'publication-domains.js', '/import-settings.js': 'import-settings.js', '/exchange.js': 'exchange.js', '/admin.js': 'admin.js', '/lists.js': 'lists.js', '/service-tls.js': 'service-tls.js', '/service-cards.js': 'service-cards.js', '/disclosures.js': 'disclosures.js'}
                if suffix in names:
                    file = STATIC / names[suffix]
                    content = file.read_bytes()
                    if suffix == '/':
                        content = content.replace(b'__BASE__', base.encode()).replace(b'__VERSION__', __version__.encode())
                    return self.reply(200, content, mimetypes.guess_type(file)[0] or 'application/octet-stream')
                return self.reply(404, dict(error='Страница не найдена.'))
            def do_POST(self):
                self.guarded(self.post)
            def post(self):
                origin = self.request_origin()
                if origin is None or self.headers.get('Origin') != origin:
                    return self.reply(403, dict(error='Откройте панель по настроенному HTTPS-адресу.'))
                path = urlsplit(self.path).path
                value = self.data()
                if path == base + '/api/login':
                    password = value.get('password', '')
                    if not isinstance(password, str) or len(password) > 1024:
                        raise ValueError('Некорректный пароль.')
                    with app.lock:
                        app.failures = [t for t in app.failures if t > time.time() - 300]
                        if len(app.failures) >= 10:
                            return self.reply(429, dict(error='Слишком много попыток. Подождите пять минут.'))
                        app.failures.append(time.time())
                    user = app.accounts.authenticate(value.get('username'), password)
                    if not user:
                        return self.reply(401, dict(error='Неверное имя пользователя или пароль.'))
                    key, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
                    with app.lock:
                        now = time.time()
                        for old in [k for k, v in app.sessions.items() if v['expires'] < now]:
                            app.sessions.pop(old, None)
                        app.sessions[key] = dict(csrf=csrf, expires=now + 28800, user=user, origin=origin)
                        app.failures.clear()
                    secure = '; Secure' if origin.startswith('https:') else ''
                    app.engine.audit('login')
                    return self.reply(200, dict(ok=True, csrf=csrf, user=user), cookie=f'studio_session={key}; Path={base}/; HttpOnly; SameSite=Strict; Max-Age=28800{secure}')
                key, session = self.session(origin)
                if not session:
                    return self.reply(401, dict(error='Войдите в панель.'))
                if not hmac.compare_digest(self.headers.get('X-CSRF-Token', ''), session['csrf']):
                    return self.reply(403, dict(error='Сессия страницы устарела. Обновите страницу.'))
                if path == base + '/api/logout':
                    with app.lock:
                        app.sessions.pop(key, None)
                        for token in [k for k, v in app.drafts.items() if v['session'] == key]:
                            app.drafts.pop(token, None)
                    return self.reply(200, dict(ok=True), cookie=f'studio_session=; Path={base}/; HttpOnly; SameSite=Strict; Max-Age=0')
                if path == base + '/api/account/password':
                    user = app.accounts.change_password(session['user']['id'], value.get('current'), value.get('password'), value.get('confirmation'))
                    with app.lock:
                        session['user'] = user
                        for old in [k for k,v in app.sessions.items() if k != key and v['user']['id'] == user['id']]:
                            app.sessions.pop(old, None)
                        app.drafts.clear()
                    app.engine.audit('password-changed', username=user['username'])
                    return self.reply(200, dict(ok=True, user=user))
                if session['user']['role'] != 'admin':
                    raise PermissionError('У вашего аккаунта доступ только для просмотра.')
                if path == base + '/api/users/manage':
                    user = app.accounts.manage(session['user']['id'], value)
                    app.engine.audit('user-' + value.get('action', 'create'), username=user['username'])
                    return self.reply(200, dict(ok=True, users=app.accounts.list()))
                if path == base + '/api/certificates/preview-rename':
                    from .certificate_names import preview as preview_certificate_name
                    checked,draft=preview_certificate_name(app.engine,value)
                    return self.reply(200,app.store_draft(checked,draft,key))
                if path == base + '/api/certificates/preview-relink':
                    from .certificate_names import preview as preview_certificate_name
                    checked,draft=preview_certificate_name(app.engine,value,relink=True)
                    return self.reply(200,app.store_draft(checked,draft,key))
                if path == base + '/api/certificates/preview-replace':
                    checked,draft=app.resources.replace_certificate(value)
                    return self.reply(200,app.store_draft(checked,draft,key))
                if path == base + '/api/certificates/manage':
                    return self.reply(200, app.resources.manage_certificate(value))
                if path == base + '/api/certificates/studio/delete':
                    return self.reply(200, app.remove_generated_https(self.via_studio_proxy(), value.get('confirm')))
                if path == base + '/api/backends/preview-edit':
                    checked,draft=app.resources.edit_pool(value)
                    return self.reply(200,app.store_draft(checked,draft,key))
                if path == base + '/api/backends/preview-delete':
                    checked, draft = app.resources.delete_backend(value)
                    return self.reply(200, app.store_draft(checked, draft, key))
                if path in (base + '/api/services/import/scan', base + '/api/services/import/preview'):
                    from .importer import Importer
                    importer=Importer(app.services)
                    if path.endswith('/scan'):return self.reply(200, importer.scan(value))
                    checked,draft=importer.preview(value)
                    return self.reply(200, app.store_draft(checked,draft,key))
                if path == base + '/api/compatibility/preview':
                    checked,draft=app.engine.compatibility_preview(value.get('revision'))
                    return self.reply(200,app.store_draft(checked,draft,key))
                if path == base + '/api/services/names/preview':
                    checked,draft=app.services.preview_names(value.get('revision'))
                    return self.reply(200, app.store_draft(checked,draft,key))
                if path == base + '/api/services/replace/preview':
                    from .replacement import preview as preview_replacement
                    checked,draft=preview_replacement(app.services,value.get('service'),value.get('revision'),value.get('target_id'),value.get('confirm'),value.get('keep_redirect',True))
                    return self.reply(200, app.store_draft(checked,draft,key))
                if path == base + '/api/services/starttls/preview':
                    from .starttls import preview as preview_starttls
                    checked,draft=preview_starttls(app.services,value)
                    return self.reply(200,app.store_draft(checked,draft,key))
                if path == base + '/api/services/exchange/preview':
                    from .exchange_groups import preview as preview_exchange
                    checked,draft=preview_exchange(app.services,value)
                    return self.reply(200,app.store_draft(checked,draft,key))
                if path == base + '/api/services/registry/sync':
                    return self.reply(200,app.engine.registry.adopt(value.get('revision')))
                if path == base + '/api/services/studio':
                    return self.reply(200, app.update_direct_service(value))
                if path == base + '/api/services/preview':
                    service=value.get('service', {})
                    from .services import clean as clean_services
                    existing=next((m for m in clean_services(app.engine.snapshot()[0])[1] if m['id']==service.get('id')),None)
                    if service.get('protocol')=='exchange' or existing and existing['protocol']=='exchange' or 'exchange_mail' in service:
                        from .exchange_mail import preview as preview_mail
                        checked,draft=preview_mail(app.services,service,value.get('revision'),value.get('action','upsert'))
                    else:checked, draft = app.services.preview(service, value.get('revision'), value.get('action', 'upsert'))
                    return self.reply(200, app.store_draft(checked, draft, key))
                if path == base + '/api/services/check':
                    return self.reply(200, app.services.connectivity(value.get('service', {})))
                if path == base + '/api/certificates/upload':
                    return self.reply(200, upload_certificate(app.engine, value))
                if path == base + '/api/preview':
                    checked, draft = app.engine.preview(value.get('content'), value.get('revision'), value.get('backup'))
                    app.store_draft(checked, draft, key)
                    return self.reply(200, checked)
                if path == base + '/api/apply':
                    if value.get('confirm') is not True:
                        raise ValueError('Подтвердите применение изменений.')
                    with app.lock:
                        draft = app.drafts.pop(value.get('token', ''), None)
                    if not draft or draft['session'] != key or draft['expires'] < time.time():
                        raise Conflict('Проверка устарела. Проверьте изменения повторно.')
                    return self.reply(200, app.engine.apply(draft))
                return self.reply(404, dict(error='Действие не найдено.'))
        return Handler

class StudioHTTPSServer(ThreadingHTTPServer):
    def __init__(self, address, handler, certfile, keyfile):
        self.context = self.certificate_context(certfile, keyfile)
        super().__init__(address, handler)

    @staticmethod
    def certificate_context(certfile, keyfile):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(certfile, keyfile, password=lambda: '')
        return context

    def process_request_thread(self, request, client_address):
        try:
            request.settimeout(10)
            connection = self.context.wrap_socket(request, server_side=True)
        except OSError:
            self.shutdown_request(request)
            return
        connection.settimeout(None)
        super().process_request_thread(connection, client_address)


def main():
    import argparse
    parser = argparse.ArgumentParser()
    group = parser.add_mutually_exclusive_group()
    group.add_argument('--reset-password', action='store_true', help='Rotate credentials, then restart the service')
    group.add_argument('--check', action='store_true', help='Check settings and HAProxy version without changing state')
    args = parser.parse_args()
    os.umask(0o077)
    settings = load()
    if args.check:
        diagnostics(settings)
        return
    app = Application(settings)
    if args.reset_password:
        app.reset_password()
        print('Password updated in state_dir/initial-password. Restart the service to revoke existing sessions.')
        return
    address = (settings['bind'], settings['port'])
    handler = app.handler()
    with ExitStack() as listeners:
        if settings.get('tls_cert'):
            try:
                server = listeners.enter_context(StudioHTTPSServer(address, handler, settings['tls_cert'], settings['tls_key']))
            except OSError as error:
                if backup_https_origin(settings):
                    print(f'Резервный HTTPS на {address[0]}:{address[1]} недоступен: {error}. '
                          'Запускаю локальный HTTP для HAProxy.', flush=True)
                    server = listeners.enter_context(ThreadingHTTPServer(('127.0.0.1', address[1]), handler))
                    app.proxy_server = server
                elif error.errno == errno.EADDRNOTAVAIL:
                    raise SystemExit(f'Studio не может слушать {address[0]}:{address[1]}. Если IP сервера изменился, '
                                     'обновите адрес через scripts/install.sh --skip-haproxy --listen НОВЫЙ_IP.') from error
                else:
                    raise
            else:
                app.direct_server = server
                proxy_host = studio_proxy_host(settings)
                if proxy_host:
                    proxy = listeners.enter_context(ThreadingHTTPServer((proxy_host, address[1]), handler))
                    threading.Thread(target=server.serve_forever, daemon=True).start()
                    listeners.callback(server.shutdown)
                    app.proxy_server = proxy
                    server = proxy
        else:
            server = listeners.enter_context(ThreadingHTTPServer(address, handler))
        notify_ready()
        print('HAProxy Studio готова. Данные: '+str(app.engine.state)+'. Пароль не выводится в журнал.', flush=True)
        server.serve_forever()
