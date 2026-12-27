"""Configure the native installation and its first HTTPS endpoint."""
import ipaddress
import json
import os
import re
import shlex
import shutil
import socket
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit

LOOPBACK = "127.0.0.1"
IGNORED_INTERFACES = ("docker", "veth", "br-", "virbr")


def ip_json(*args):
    try:
        return json.loads(subprocess.check_output(["ip", "-j", "-4", *args], stderr=subprocess.DEVNULL))
    except (OSError, subprocess.SubprocessError):
        return []


def select_address(requested):
    if requested == LOOPBACK:
        return LOOPBACK
    interfaces = ip_json("address", "show", "up", "scope", "global")
    addresses = {
        row["ifname"]: [address["local"] for address in row.get("addr_info", [])]
        for row in interfaces
    }
    if requested:
        ipaddress.IPv4Address(requested)
        if not any(requested in ips for ips in addresses.values()):
            raise ValueError(f"Адрес {requested} отсутствует на активном сетевом интерфейсе.")
        return requested
    for route in sorted(ip_json("route", "show", "default"), key=lambda row: row.get("metric", 0)):
        choices = addresses.get(route.get("dev"), [])
        if choices:
            return route["prefsrc"] if route.get("prefsrc") in choices else choices[0]
    choices = [ip for name, ips in addresses.items() if not name.startswith(IGNORED_INTERFACES) for ip in ips]
    if len(choices) == 1:
        return choices[0]
    print("Основной IP не определён. Укажите адрес явно через --listen IPv4.", file=sys.stderr)
    return LOOPBACK


def create_certificate(state, address):
    state.mkdir(parents=True, mode=0o700, exist_ok=True)
    # A separate directory per IP leaves a previously trusted certificate intact.
    target = state / ("https-" + address)
    if not target.exists():
        with tempfile.TemporaryDirectory(dir=state) as folder:
            staging = Path(folder) / "tls"
            staging.mkdir(mode=0o700)
            subprocess.run(
                ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "365",
                 "-subj", "/CN=HAProxy Studio", "-addext", f"subjectAltName=IP:{address}",
                 "-addext", "basicConstraints=critical,CA:FALSE", "-addext", "extendedKeyUsage=serverAuth",
                 "-out", str(staging / "cert.pem"), "-keyout", str(staging / "key.pem")],
                check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
            )
            staging.rename(target)
    return str(target / "cert.pem"), str(target / "key.pem")


def configure(address, path, template, backup=False):
    existing = path.is_file()
    config = json.loads((path if existing else template).read_text())
    old_bind = config.get("bind", LOOPBACK)
    origin = urlsplit(config.get("public_url", ""))
    keep_origin = existing and origin.scheme == "https" and origin.hostname not in (old_bind, LOOPBACK, "localhost")
    if backup and (not keep_origin or origin.hostname == address or ipaddress.IPv4Address(address).is_loopback):
        raise ValueError("Для резервного входа нужен существующий HTTPS-адрес панели и отдельный IPv4 интерфейса.")
    if existing and address == old_bind and not backup:
        return
    config["bind"] = address
    port = config.get("port", 9130)
    if address == LOOPBACK:
        if not keep_origin:
            config["public_url"] = f"http://{address}:{port}"
        config.pop("tls_cert", None)
        config.pop("tls_key", None)
        config.pop("studio_certificate_label", None)
        config.pop("backup_https", None)
    else:
        state = Path(config.get("state_dir", "/var/lib/haproxy-studio"))
        old_local_certificate = str(state / ("https-" + old_bind) / "cert.pem")
        if backup or not keep_origin or not config.get("tls_key") or config.get("tls_cert") in (None, old_local_certificate):
            config["tls_cert"], config["tls_key"] = create_certificate(state, address)
            config.pop("studio_certificate_label", None)
        if not keep_origin:
            config["public_url"] = f"https://{address}:{port}"
            config.pop("backup_https", None)
        if backup:
            config["backup_https"] = True
    if not existing:
        packaged_socket = Path("/run/haproxy/admin.sock")
        if packaged_socket.is_socket():
            config["runtime_socket"] = str(packaged_socket)
    write_settings(path, config)


def write_settings(path, config):
    atomic_write(path, (json.dumps(config, ensure_ascii=False, indent=2) + "\n").encode())


def atomic_write(path, body):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as output:
        temporary = Path(output.name)
        try:
            if path.exists():
                info = path.stat()
                os.fchmod(output.fileno(), info.st_mode & 0o777)
                os.fchown(output.fileno(), info.st_uid, info.st_gid)
            output.write(body)
            output.flush()
            temporary.replace(path)
        finally:
            temporary.unlink(missing_ok=True)


def runtime_ready(path):
    if not path or not path.startswith("/"):
        return False
    try:
        with socket.socket(socket.AF_UNIX) as client:
            client.settimeout(1)
            client.connect(path)
            client.sendall(b"show info\n")
            response = client.makefile("rb").read(65536)
            return any(line.startswith(b"Version: ") for line in response.splitlines())
    except OSError:
        return False


def configured_sockets(body):
    for line in body.decode(errors="replace").splitlines():
        if not re.match(r"^\s*stats\s+socket\s+", line):
            continue
        try:
            endpoint = shlex.split(line, comments=True)[2]
        except (ValueError, IndexError):
            continue
        yield endpoint.removeprefix("unix@")


def setup_stats(path):
    config = json.loads(path.read_text())
    haproxy = Path(config["config_file"]).resolve(strict=True)
    body = haproxy.read_bytes()
    extra_dir = config.get("extra_config_dir")
    extra = sorted(Path(extra_dir).glob("*.cfg")) if extra_dir else []
    candidates = [config.get("runtime_socket"), *configured_sockets(body)]
    for file in extra:
        candidates.extend(configured_sockets(file.read_bytes()))
    for candidate in dict.fromkeys(candidates):
        if runtime_ready(candidate):
            if config.get("runtime_socket") != candidate:
                config["runtime_socket"] = candidate
                write_settings(path, config)
            print("Статистика HAProxy:", candidate)
            return

    endpoint = "/run/haproxy-studio-stats.sock"
    directive = f"    stats socket {endpoint} mode 600 level user\n".encode()
    if endpoint in configured_sockets(body):
        candidate = body
    else:
        if os.path.lexists(endpoint):
            raise ValueError(f"Путь {endpoint} уже занят. Проверьте конфигурацию сокетов HAProxy.")
        global_header = re.search(rb"(?m)^[ \t]*global[ \t]*(?:#[^\n]*)?\r?\n", body)
        offset = global_header.end() if global_header else 0
        prefix = body[:offset] if global_header else b"global\n"
        candidate = prefix + directive + body[offset:]

    binary = config.get("haproxy_binary", "auto")
    if binary == "auto":
        binary = shutil.which("haproxy") or "/usr/sbin/haproxy"
    with tempfile.NamedTemporaryFile(dir=haproxy.parent) as draft:
        draft.write(candidate)
        draft.flush()
        command = [binary, "-c", "-f", draft.name]
        for file in extra:
            command += ["-f", str(file)]
        subprocess.run(command, check=True)

    backup = None
    if candidate != body:
        if haproxy.read_bytes() != body:
            raise ValueError("Конфигурация HAProxy изменилась во время проверки.")
        with tempfile.NamedTemporaryFile(prefix=haproxy.name + ".before-stats-",
                                         dir=haproxy.parent, delete=False) as copy:
            copy.write(body)
            backup = copy.name
        print("Копия конфига HAProxy:", backup)
        atomic_write(haproxy, candidate)
    try:
        subprocess.run(["systemctl", "reload-or-restart", "haproxy"], check=True)
        for _ in range(10):
            if runtime_ready(endpoint):
                break
            time.sleep(0.25)
        else:
            raise ValueError(f"HAProxy не открыл socket статистики {endpoint}.")
        config["runtime_socket"] = endpoint
        write_settings(path, config)
    except (OSError, ValueError, subprocess.SubprocessError):
        if backup and haproxy.read_bytes() == candidate:
            atomic_write(haproxy, body)
            subprocess.run(["systemctl", "reload-or-restart", "haproxy"], check=False)
        raise
    print("Статистика HAProxy:", endpoint)


def enable_management(path):
    from haproxy_studio.settings import load
    from haproxy_studio.startup import require_compatible

    raw = path.read_bytes()
    settings = load(path)
    require_compatible(settings["haproxy_binary"])
    command = [settings["haproxy_binary"], "-c", "-f", settings["config_file"]]
    if settings.get("extra_config_dir"):
        for file in sorted(Path(settings["extra_config_dir"]).glob("*.cfg")):
            command += ["-f", str(file)]
    subprocess.run(command, check=True)
    if not settings["reload_command"] or not settings["health_command"]:
        raise ValueError("Для режима управления настройте команды reload_command и health_command.")
    subprocess.run(settings["health_command"], check=True)
    if path.read_bytes() != raw:
        raise ValueError("Настройки Studio изменились во время проверки.")
    config = json.loads(raw)
    config["read_only"] = False
    write_settings(path, config)


def main():
    command, *args = sys.argv[1:]
    if command == "address":
        print(select_address(args[0]))
    elif command == "configure":
        configure(args[0], Path(args[1]), Path(args[2]), backup=args[3:] == ["yes"])
    elif command == "stats":
        setup_stats(Path(args[0]))
    elif command == "manage":
        enable_management(Path(args[0]))
    elif command == "show":
        config = json.loads(Path(args[0]).read_text())
        print("Режим:", "наблюдение" if config.get("read_only", True) else "управление")
        print("Адрес панели:", config.get("public_url", "http://127.0.0.1:9130").rstrip("/")
              + config.get("base_path", "/haproxy-admin").rstrip("/") + "/")
        if config.get("backup_https"):
            port = config.get("port", 9130)
            authority = config["bind"] if port == 443 else f'{config["bind"]}:{port}'
            print("Резервный адрес:", f'https://{authority}' + config.get("base_path", "/haproxy-admin").rstrip("/") + "/")
        print("Файл начального пароля:", Path(config.get("state_dir", "/var/lib/haproxy-studio")) / "initial-password")
        if config.get("tls_cert"):
            print("Локальный сертификат:", config["tls_cert"])
            subprocess.run(["openssl", "x509", "-in", config["tls_cert"], "-noout", "-fingerprint", "-sha256"], check=False)
    else:
        raise ValueError("Неизвестная команда установщика.")


if __name__ == "__main__":
    try:
        os.umask(0o077)
        main()
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        sys.exit(f"Ошибка настройки Studio: {error}")
