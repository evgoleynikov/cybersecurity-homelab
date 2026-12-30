# Евгений Олейников / Evgeny Oleynikov

**Junior SOC Analyst / SOC L1**

[Сайт-портфолио](https://evgoleynikov.github.io/cybersecurity-homelab/) · [LinkedIn](https://www.linkedin.com/in/evgoleynikov/) · [Разбор события в Wazuh](wazuh-soc-lab/docs/incident-investigation.md)

Направление: мониторинг событий, расследование учебных инцидентов и базовая защита Linux.

Самостоятельно разворачиваю домашнюю лабораторию и проверяю настройки на собственных виртуальных машинах. Здесь представлены три подробных проекта домашней лаборатории и пять кейсов по ранее выполненным учебным работам: технические отчёты, конфигурации и результаты практических проверок.

## Реализованные проекты

| Проект | Что сделано | Результат и материалы |
|---|---|---|
| **01 — Linux Server Deployment & Hardening** | Ubuntu Server на NAS TerraMaster, OpenSSH, ED25519, UFW и Nginx | Проверены вход по ключу, отказ парольного входа и локальная HTTP-страница. [Технический отчёт](docs/01-linux-server-hardening.md) |
| **02 — Wazuh SOC Home Lab** | Wazuh 4.14.10, Debian 13, FIM, Auditd / Who-data, собственное правило и Python Active Response | Правило `100100` уровня `10`, определение пользователя и процесса, журнал реакции, анализ CVE и исправление SCA `42060`. [Обзор проекта](wazuh-soc-lab/README.md) · [Расследование](wazuh-soc-lab/docs/incident-investigation.md) · [Скриншоты и журнал](wazuh-soc-lab/evidence/README.md) |
| **08 — [AI SOC Assistant](projects/ai-soc-assistant/README.md)** | Python, Streamlit, Wazuh Indexer и эксперименты с локальной моделью через Ollama | Разбор пяти алертов за 68,526 секунды, корреляция событий аутентификации и SCA, автономный пример на Python. |

## Практические бизнес-кейсы

- [Миграция и безопасность корпоративной почты](projects/corporate-email-security/README.md) — После перебоев у Beget подготовил четыре ящика в Timeweb и переключил приём почты для действующего домена.
- [Восстановление доступности корпоративных данных](projects/corporate-data-recovery-api/README.md) — Скачал 1 857 файлов из четырёх исходных каталогов. Успешность выгрузки через REST API составила 99,68%.

## Дополнительные проекты из учебных PDF-отчётов

Ниже — **пять отдельных учебных кейсов** по ранее выполненным практическим работам. В каталоге собраны описания результатов и скриншоты из исходного PDF-отчёта.

| Проект | Что можно посмотреть |
|---|---|
| **03 — [ELK: централизованный сбор логов](projects/03-elk-centralized-logging/README.md)** | В Kibana Discover нашёл записи по пользователю и маршрутизатору. Два запроса вернули 7 и 313 результатов. |
| **04 — [Suricata IDS](projects/04-suricata-ids/README.md)** | Сопоставил предупреждение DNS с SID 2100257 в fast.log сенсора и на сервере журналов по времени и сетевым адресам. |
| **05 — [Angie + ModSecurity WAF](projects/05-angie-modsecurity-waf/README.md)** | После теста Nikto нашёл запросы тестового хоста в локальном журнале аудита ModSecurity. |
| **06 — [Active Directory](projects/06-active-directory/README.md)** | Проверил двустороннее доверие доменов. На Windows-клиенте команда whoami показала доменную учётную запись. |
| **07 — [Cisco: VLAN, ACL, OSPF, GRE/IPsec](projects/07-cisco-network-security/README.md)** | На маршрутизаторе проверил активную ассоциацию IPsec. Счётчики показали 59 зашифрованных и 107 расшифрованных пакетов. |

[Каталог учебных работ](projects/README.md).

## Подтверждённая практика

- **Linux и удалённый доступ:** развёртывание Ubuntu, диагностика служб, проверка ключа хоста, настройка ED25519 и отключение SSH-аутентификации по паролю.
- **Сетевой доступ:** DHCP, виртуальные сети QEMU / VirtualBox и правила UFW. 
- **Мониторинг:** подключение агента Wazuh, анализ успешного SSH-входа `5715`, контроль создания, изменения и удаления файлов; для изменения опубликованы скриншоты.
- **Анализ действий:** различение исходного пользователя `evgeny`, эффективного пользователя `root` и процесса `/usr/bin/tee` по Who-data.
- **Правила и автоматизация:** собственное правило `100100` и безопасный Active Response, записывающий событие в журнал.
- **Оценка состояния хоста:** проверка версий пакетов при анализе CVE, исправление одной проверки CIS и повторный SCA-контроль.

## Технологии и инфраструктура

| Стенд | Компоненты |
|---|---|
| Linux-сервер | TerraMaster F2-425 Plus · TOS 7 · QEMU · Ubuntu Server 24.04 LTS · OpenSSH · UFW · Nginx |
| SOC-лаборатория | Lenovo / Windows · VirtualBox · Ubuntu 24.04 · Wazuh 4.14.10 (Manager, Indexer, Dashboard, Filebeat) · Debian 13 · Wazuh Agent · journald · Auditd |
| Примеры автоматизации | Python 3 · XML · Git |

Стенды выполняют разные задачи: сайт и базовая защита Linux изучались на NAS, мониторинг Wazuh — в отдельной лаборатории VirtualBox.

## Как проверить результаты

Начать можно с [обзора Wazuh](wazuh-soc-lab/README.md), затем открыть [SOC Incident Ticket и хронологию](wazuh-soc-lab/docs/incident-investigation.md) и сопоставить выводы со [скриншотами и журналом](wazuh-soc-lab/evidence/README.md).

Технические детали настройки и тестирования приведены в [заметках по развёртыванию](wazuh-soc-lab/docs/deployment-notes.md). Обновлённый Python-скрипт прошёл локальные тесты; подтверждённые события Wazuh приведены отдельно.

## Сайт и контакт

Для связи по вакансиям — [Telegram @oleynikovevg](https://t.me/oleynikovevg).

- **GitHub:** [evgoleynikov](https://github.com/evgoleynikov).
- **Сайт-портфолио:** [публичная версия GitHub Pages](https://evgoleynikov.github.io/cybersecurity-homelab/). [Описание публикации](website/README.md).
- **Исходники сайта:** [HTML-страница](website/index.html).

Nginx на NAS обновляется отдельно. Публичная версия размещается на GitHub Pages. 
