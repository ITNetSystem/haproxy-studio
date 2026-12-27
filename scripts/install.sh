#!/bin/sh
set -eu

usage() {
  printf '%s\n' 'sudo sh scripts/install.sh [--listen IPv4 | --backup-ip IPv4] [--system-haproxy] [--upgrade-haproxy | --skip-haproxy] [--setup-stats] [--manage | --read-only]' \
    '  --listen IPv4      Адрес панели. 127.0.0.1 оставляет доступ через SSH-туннель.' \
    '  --backup-ip IPv4   Добавить прямой HTTPS по IP к существующему HTTPS-адресу панели.' \
    '  --system-haproxy   Только репозитории APT, уже настроенные на сервере.' \
    '  --upgrade-haproxy  Обновить установленный пакет HAProxy на Ubuntu без вопроса.' \
    '  --skip-haproxy     Не устанавливать и не обновлять пакет HAProxy.' \
    '  --setup-stats      Подключить статистику HAProxy. При добавлении socket требуется reload.' \
    '  --manage           Включить управление после проверки HAProxy.' \
    '  --read-only        При первой установке оставить режим наблюдения.'
}

listen=
backup_ip=no
system_packages=no
haproxy_action=ask
setup_stats=no
management=auto
installed_haproxy=no
while [ "$#" -gt 0 ]; do
  case "$1" in
    --listen|--backup-ip)
      [ "$#" -ge 2 ] && [ -z "$listen" ] || { usage >&2; exit 2; }
      if [ "$1" = --backup-ip ]; then backup_ip=yes; fi
      listen=$2
      shift ;;
    --system-haproxy) system_packages=yes ;;
    --upgrade-haproxy) haproxy_action=upgrade ;;
    --skip-haproxy) haproxy_action=skip ;;
    --setup-stats) setup_stats=yes ;;
    --manage) management=yes ;;
    --read-only) management=no ;;
    --help|-h) usage; exit 0 ;;
    *) usage >&2; exit 2 ;;
  esac
  shift
done
if [ "$(id -u)" -ne 0 ]; then echo 'Запустите установщик через sudo.' >&2; exit 1; fi
command -v python3 >/dev/null || { echo 'Сначала установите Python 3.9+.' >&2; exit 1; }
python3 -c 'import sys; assert sys.version_info >= (3,9), "Python 3.9+ required"'
command -v systemctl >/dev/null || { echo 'Для нативной установки нужен systemd.' >&2; exit 1; }

source_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
config=/etc/haproxy-studio/config.json
first_install=no
if [ ! -f "$config" ]; then first_install=yes; fi
if [ "$backup_ip" = yes ] && [ "$first_install" = yes ]; then
  echo 'Сначала установите Studio и настройте основной HTTPS-адрес панели.' >&2
  exit 1
fi

if [ -r /etc/os-release ]; then
  . /etc/os-release
fi
if [ "$first_install" = yes ] && [ -z "$listen" ] && [ "${ID:-}" != ubuntu ]; then
  listen=127.0.0.1
fi

# Validate the selected address before making package changes.
if [ "$first_install" = yes ] || [ -n "$listen" ]; then
  listen=$(python3 "$source_dir/scripts/setup-config.py" address "$listen")
  if [ "$listen" != 127.0.0.1 ]; then
    command -v openssl >/dev/null || { echo 'Для первого запуска HTTPS установите openssl.' >&2; exit 1; }
    printf 'Настраиваю прямой HTTPS-доступ на IP %s.\n' "$listen"
  fi
fi

if [ "${ID:-}" = ubuntu ] && [ "$haproxy_action" != skip ]; then
  if command -v haproxy >/dev/null || [ -x /usr/local/sbin/haproxy ] || [ -x /usr/sbin/haproxy ] ||
     [ "$(dpkg-query -W -f='${db:Status-Status}' haproxy 2>/dev/null || true)" = installed ]; then
    answer=no
    if [ "$haproxy_action" = upgrade ]; then
      answer=yes
    elif [ -t 0 ]; then
      printf '%s' 'HAProxy уже установлен. Обновить пакет из текущих репозиториев APT? Это может перезапустить HAProxy [y/N] '
      read -r answer || answer=no
    fi
    case "$answer" in
      y|Y|yes|YES|д|Д|да|Да)
        if [ "$(dpkg-query -W -f='${db:Status-Status}' haproxy 2>/dev/null || true)" = installed ] &&
           [ "$(command -v haproxy || printf /usr/sbin/haproxy)" = /usr/sbin/haproxy ]; then
          apt-get -o APT::Update::Error-Mode=any update
          candidate=$(LC_ALL=C apt-cache policy haproxy | awk '/Candidate:/ {print $2; exit}')
          case "${candidate#*:}" in
            2.[4-9].*|3.[0-4].*)
              if [ -d /etc/haproxy ]; then
                backup=$(mktemp -d /etc/haproxy.backup-XXXXXXXX)
                cp -a /etc/haproxy/. "$backup/"
                printf 'Резервная копия HAProxy: %s\n' "$backup"
              fi
              apt-get -y -o Dpkg::Options::=--force-confold install --only-upgrade haproxy
              ;;
            *) printf 'Кандидат APT %s вне веток HAProxy 2.4–3.4. Обновление пропущено.\n' "$candidate" >&2 ;;
          esac
        else
          echo 'Текущий HAProxy установлен вне системного пакета. Обновите его тем же способом, которым его установили.' >&2
        fi
        ;;
    esac
  else
    branch=
    if [ "$system_packages" = no ]; then
      case "$(dpkg --print-architecture):${VERSION_CODENAME:-}" in
        amd64:jammy|arm64:jammy) branch=3.0 ;;
        amd64:noble|arm64:noble) branch=3.2 ;;
        amd64:resolute|arm64:resolute) branch=3.4 ;;
      esac
    fi
    apt-get -o APT::Update::Error-Mode=any update
    if [ -n "$branch" ]; then
      printf 'Устанавливаю последнюю пакетную версию ветки %s из ppa:vbernat/haproxy-%s.\n' "$branch" "$branch"
      apt-get install -y --no-install-recommends software-properties-common
      add-apt-repository --yes --no-update "ppa:vbernat/haproxy-$branch"
      apt-get -o APT::Update::Error-Mode=any update
      apt-get -y -o Dpkg::Options::=--force-confold install "haproxy=$branch.*"
    else
      echo 'Устанавливаю HAProxy из настроенных репозиториев APT.'
      apt-get -y -o Dpkg::Options::=--force-confold install haproxy
    fi
    systemctl enable --now haproxy
    setup_stats=yes
    installed_haproxy=yes
  fi
fi

install -d -m 755 /opt/haproxy-studio /etc/haproxy-studio
install -d -m 700 /var/lib/haproxy-studio
cp -R "$source_dir/haproxy_studio" /opt/haproxy-studio/
if [ -n "$listen" ]; then
  python3 "$source_dir/scripts/setup-config.py" configure "$listen" "$config" "$source_dir/config.example.json" "$backup_ip"
fi
if [ "$setup_stats" = yes ]; then
  python3 "$source_dir/scripts/setup-config.py" stats "$config"
fi
if [ "$management" = yes ]; then
  PYTHONPATH="$source_dir" python3 "$source_dir/scripts/setup-config.py" manage "$config"
elif [ "$management" = auto ] && [ "$first_install" = yes ] && [ "$installed_haproxy" = yes ]; then
  if ! PYTHONPATH="$source_dir" python3 "$source_dir/scripts/setup-config.py" manage "$config"; then
    echo 'HAProxy не прошёл проверку. Studio запустится в режиме наблюдения.' >&2
  fi
fi
install -m 644 "$source_dir/deploy/haproxy-studio.service" /etc/systemd/system/haproxy-studio.service
systemctl daemon-reload
if [ "$first_install" = yes ]; then
  if [ -f /etc/haproxy/haproxy.cfg ]; then
    systemctl enable --now haproxy-studio
  else
    echo 'После настройки HAProxy запустите панель командой sudo systemctl enable --now haproxy-studio.'
  fi
elif [ -n "$listen" ] || [ "$setup_stats" = yes ] || [ "$management" = yes ]; then
  systemctl restart haproxy-studio
else
  echo 'Файлы Studio обновлены. Для загрузки обновления выполните sudo systemctl restart haproxy-studio.'
fi
python3 "$source_dir/scripts/setup-config.py" show "$config"
echo 'При первом входе используйте admin и пароль из файла initial-password в каталоге данных.'
