
# Cybersecurity Home Lab

Практическая домашняя лаборатория по информационной безопасности.

## Цель проекта

Развёртывание собственной IT-инфраструктуры для изучения Linux, сетевых технологий, защиты серверов и мониторинга событий безопасности.

## Инфраструктура

- NAS: TerraMaster F2-425 Plus
- Виртуализация: TerraMaster VMs (QEMU)
- Операционная система: Ubuntu Server 24.04 LTS
- Веб-сервер: Nginx
- Удалённое администрирование: OpenSSH
- Брандмауэр: UFW

### Логическая схема инфраструктуры

```mermaid
flowchart TB
    A["MacBook — рабочее место"]
    B["TP-Link — роутер / DHCP"]
    C["TerraMaster F2-425 Plus"]
    D["Ubuntu Server 24.04 LTS"]
    E["OpenSSH — ключ ED25519"]
    F["UFW — сетевой экран"]
    G["Nginx — веб-сервер"]

    A <-->|"Локальная сеть"| B
    B <-->|"LAN / 1 Гбит/с"| C

    subgraph NAS["TOS 7 · Open vSwitch · VMs"]
      C -->|"QEMU / виртуальная машина"| D
      D --- E
      D --- F
      D --- G
    end
```

*Схема отражает логическую архитектуру действующей домашней лаборатории. В дальнейшем будет заменена на схему из draw.io.*
  
## Выполненные работы

- [x] Развёрнута виртуальная машина Ubuntu Server
- [x] Настроено сетевое подключение
- [x] Настроен SSH-доступ по ключам ED25519
- [x] Отключена парольная авторизация SSH
- [x] Настроен UFW с ограничением входящих соединений
- [x] Установлен и протестирован Nginx
- [x] Создана первая HTML-страница

### Практические проекты

**01. Развёртывание и базовая защита Linux-сервера**

[📄 Открыть технический отчёт — Linux Server Deployment & Hardening](docs/01-linux-server-hardening.md)

Развёртывание Ubuntu Server на NAS TerraMaster, настройка SSH-аутентификации по ключам ED25519, ограничение сетевого доступа через UFW и публикация тестовой страницы Nginx.
  
**02. Wazuh SOC Home Lab — Threat Detection & Incident Investigation**

[📄 Open the Wazuh SOC Lab technical portfolio](wazuh-soc-lab/README.md)

Wazuh 4.14.10 on Ubuntu with a Debian 13 agent: SSH monitoring, FIM/Who-data, custom rule 100100, safe Active Response, vulnerability assessment, CIS remediation, and a documented controlled investigation. The original source reports and example configurations are under `wazuh-soc-lab/`.

## Следующие этапы

- [ ] Подготовить технические отчёты
- [ ] Добавить схемы инфраструктуры
- [ ] Настроить Git и публикацию сайта
- [ ] Развернуть систему мониторинга безопасности
- [ ] Выполнить практические сценарии анализа событий

## Автор

Evgeny Oleynikov — начинающий специалист по информационной безопасности.
  
