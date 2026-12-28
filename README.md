# HAProxy Studio

Веб-панель с русским интерфейсом для управления HAProxy на вашем Linux-сервере. Публикуйте сервисы, редактируйте конфигурацию, управляйте сертификатами и смотрите статистику HAProxy. Проект распространяется по [лицензии MIT](LICENSE).

[Пошаговая установка](docs/installation.ru.md) · [Параметры установщика](docs/installation.ru.md#параметры-установщика) · [История изменений](CHANGELOG.md) · [English](README.en.md)

## Установка

| Где устанавливаете | Порядок действий |
|---|---|
| Ubuntu 22.04, 24.04 или 26.04 | [Установите зависимости](docs/installation.ru.md#ubuntu). Установщик Studio может поставить и запустить HAProxy, если его ещё нет. |
| Debian 12+ | [Установите HAProxy через APT](docs/installation.ru.md#debian), затем установите Studio. |
| Rocky Linux 9, AlmaLinux 9 или CentOS Stream 9 | [Установите HAProxy через DNF](docs/installation.ru.md#rocky-linux-almalinux-и-centos-stream), затем установите Studio. |
| Docker Compose на Linux | [Запустите режим наблюдения](docs/installation.ru.md#docker-compose-для-наблюдения) рядом с уже работающим HAProxy. |

Для управления нужны **Python 3.9+**, **systemd**, OpenSSL и стабильный **HAProxy 2.4–3.4**. Ветка пакетного HAProxy зависит от ОС. [Поддерживаемые варианты и проверки](docs/installation.ru.md#шаг-1-выберите-свою-ос)

После установки зависимостей на чистой Ubuntu:

```sh
git clone https://github.com/ITNetSystem/haproxy-studio.git
cd haproxy-studio
sudo sh scripts/install.sh
```

Установщик напечатает адрес панели и путь к начальному паролю. Логин **`admin`**. Если на сервере уже работает HAProxy, выполните установку с `--skip-haproxy`, затем [сверьте настройки и включите управление](docs/installation.ru.md#шаг-4-сверьте-настройки-сервера).

## Обновление Studio

В каталоге исходников выполните:

```sh
git pull --ff-only
sudo sh scripts/install.sh --skip-haproxy
sudo systemctl restart haproxy-studio
```

[Отдельное обновление пакета HAProxy и обновление Docker](docs/installation.ru.md#обновление-установленной-панели)

## Работа с панелью

- Создавайте публикации HTTP/HTTPS, Exchange, RD Gateway, RD Web, RDP, почтовых и других TCP/TLS-сервисов. [Публикация сервисов](docs/services.ru.md)
- Переносите поддерживаемые правила из существующего HAProxy в управляемые сервисы. [Импорт конфигурации](docs/import.ru.md)
- Просматривайте изменения и применяйте их после проверки локальным HAProxy. Studio сохраняет резервную копию и пытается восстановить прежнюю конфигурацию при ошибке reload.
- Управляйте аккаунтами, сертификатами и вручную настроенными группами серверов. [Администрирование](docs/administration.ru.md)
- Настройте доступ к Studio по домену через HAProxy и при необходимости добавьте резервный HTTPS-вход по IP. [Публикация панели](docs/installation.ru.md#постоянный-доступ-по-https)

[Диагностика](docs/installation.ru.md#если-что-то-не-работает) · [Резервные копии и восстановление пароля](docs/installation.ru.md#резервная-копия-и-восстановление-пароля) · [Сообщить об уязвимости](SECURITY.md)
