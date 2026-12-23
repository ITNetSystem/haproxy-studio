"""Configure the native installation and its first HTTPS endpoint."""
import ipaddress
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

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


def configure(address, path, template):
    existing = path.is_file()
    config = json.loads((path if existing else template).read_text())
    config["bind"] = address
    port = config.get("port", 9130)
    if address == LOOPBACK:
        config["public_url"] = f"http://{address}:{port}"
        config.pop("tls_cert", None)
        config.pop("tls_key", None)
    else:
        state = Path(config.get("state_dir", "/var/lib/haproxy-studio"))
        config["tls_cert"], config["tls_key"] = create_certificate(state, address)
        config["public_url"] = f"https://{address}:{port}"
    if not existing:
        packaged_socket = Path("/run/haproxy/admin.sock")
        if packaged_socket.is_socket():
            config["runtime_socket"] = str(packaged_socket)
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as output:
        temporary = Path(output.name)
        try:
            json.dump(config, output, ensure_ascii=False, indent=2)
            output.write("\n")
            output.flush()
            temporary.replace(path)
        finally:
            temporary.unlink(missing_ok=True)


def main():
    command, *args = sys.argv[1:]
    if command == "address":
        print(select_address(args[0]))
    elif command == "configure":
        configure(args[0], Path(args[1]), Path(args[2]))
    elif command == "show":
        config = json.loads(Path(args[0]).read_text())
        print("Адрес панели:", config.get("public_url", "http://127.0.0.1:9130").rstrip("/")
              + config.get("base_path", "/haproxy-admin").rstrip("/") + "/")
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
