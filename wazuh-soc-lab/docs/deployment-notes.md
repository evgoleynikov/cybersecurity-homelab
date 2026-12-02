# Развёртывание Wazuh и проверка примеров

**Целевая версия:** Wazuh 4.14.10. **Дата проверки репозитория:** 2 декабря 2026 года.

## 1. Что относится к практике, а что — к текущей проверке

| Материал | Статус |
|---|---|
| Подключение агента, SSH, FIM / Who-data, `100100`, первоначальный Active Response | Получены в лаборатории; доступны [скриншоты и журнал](../evidence/README.md) |
| XML и фрагменты `ossec.conf` | Восстановлены по практике, а не выгружены с Manager / Agent; сопоставлены с документацией и базовыми правилами `v4.14.10` |
| Текущий Python | Доработан при проверке портфолио; локальные тесты используют синтетические сообщения и временный каталог |
| Проверка текущих файлов на работающем Wazuh | Не выполнялась: доступа к учебным ВМ в этой работе не использовали |

## 2. Состав и размещение

- **Lenovo / Windows / VirtualBox:** Host-only `192.168.100.0/24`, у ВМ также NAT для обновлений.
- **Ubuntu 24.04 `wasuh-soc`, `192.168.100.10`:** Wazuh Manager, Indexer, Dashboard и Filebeat.
- **Debian 13 `linux-client`, `192.168.100.30`:** Wazuh Agent 4.14.10, ID `001`, journald, Auditd и Who-data.

| Узел | Путь | Назначение |
|---|---|---|
| Manager / Ubuntu | `/var/ossec/etc/rules/soc_lab_rules.xml` | Пользовательское правило |
| Manager / Ubuntu | `/var/ossec/etc/ossec.conf` | Блоки `<command>` и `<active-response>` внутри `<ossec_config>` |
| Agent / Debian | `/var/ossec/etc/ossec.conf` | Настройка FIM в существующем `<syscheck>` |
| Agent / Debian | `/var/ossec/active-response/bin/soc-lab-response.py` | Исполняемый скрипт, `root:wazuh`, `0750` |
| Agent / Debian | `/var/ossec/logs/soc-lab-response.log` | Журнал реакции; доверенный каталог, файл `root:wazuh`, `0640` |

NAS с Nginx относится к отдельному проекту Linux Hardening и не является этим Wazuh Manager.

## 3. FIM / Auditd / Who-data — Agent

В существующий `<syscheck>` на Debian добавлена строка:

```xml
<directories whodata="yes">/tmp/wazuh-fim-test</directories>
```

Тестовый каталог должен существовать до начала наблюдения. В практикуме после перезапуска агента `sudo auditctl -l` показал:

```text
-w /tmp/wazuh-fim-test -p wa -k wazuh_fim
```

Это запись из исходных заметок. Аудит записи и изменения атрибутов дополняет FIM сведениями о пользователе и процессе, что видно на [скриншоте Who-data](../evidence/03-whodata-process.webp).

В каталог помещались только тестовые данные. Параметр `report_changes` в опубликованный пример не добавлен: сохранения содержимого реальных конфигураций этот сценарий не требует.

## 4. Правило 100100 — Manager

[Опубликованный XML](../rules/soc_lab_rules.xml) корректен как XML и соответствует схеме дочернего FIM-правила:

- `if_sid=550` — изменение файла (`syscheck_integrity_changed`). Создание `554` и удаление `553` этим правилом не покрываются.
- `<field name="file">` использует поле декодера FIM. В итоговом alert этот путь находится в `syscheck.path`. Подмена имени XML-поля на `syscheck.path` была бы ошибкой.
- `type="pcre2"`, якоря `^…$` и экранированная точка ограничивают правило одним путём `/tmp/wazuh-fim-test/whodata-test.txt`.
- ID `100100` и уровень `10` соответствуют опубликованной карточке события. Английское `description` сохранено для сопоставления со скриншотом.

Повышенный уровень — выбор для учебного теста. Правило не различает разрешённое и вредоносное изменение, не выявляет произвольные атаки и не выполняет корреляцию SSH-сессии.

Базовые правила сверены в [исходниках Wazuh `v4.14.10`](https://github.com/wazuh/wazuh/blob/v4.14.10/ruleset/rules/0015-ossec_rules.xml); соответствие полей — в [документации пользовательских правил FIM](https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/creating-custom-fim-rules.html).

## 5. Stateless Active Response

На Manager внутри существующего `<ossec_config>` используются следующие фрагменты:

```xml
<command>
  <name>soc-lab-response</name>
  <executable>soc-lab-response.py</executable>
  <timeout_allowed>no</timeout_allowed>
</command>

<active-response>
  <disabled>no</disabled>
  <command>soc-lab-response</command>
  <location>local</location>
  <rules_id>100100</rules_id>
</active-response>
```

`location=local` означает агент, породивший событие. Это не указание запускать скрипт на Manager. Скрипт нужно отдельно разместить на Debian; GitHub этого не делает.

Реакция однократная и не имеет отменяемого действия: `timeout_allowed=no`, `<timeout>` отсутствует. По протоколу stateless-реакции читается одна JSON-строка из stdin с `command=add`; обмен `check_keys` для stateful-дедупликации здесь не используется. Повторные вызовы могут оставить повторные записи.

### Текущая версия Python

[Скрипт](../active-response/soc-lab-response.py) рассчитан на Linux и стандартную библиотеку Python 3. Он:

- проверяет версию сообщения, команду, вложенные типы, ID `100100` и необходимые поля; ограничивает длину ввода;
- читает одну строку и не ждёт закрытия stdin;
- не выполняет shell-команд и не использует путь из события для доступа к файлу;
- дописывает только в фиксированный журнал, отказывается от символьной / жёсткой ссылки, FIFO, чужого владельца и файла с правом записи для группы или остальных;
- хранит только время UTC, команду, ID правила, имя агента и путь в формате JSON Lines; управляющие символы экранируются;
- при ошибке завершает работу с кодом `1`, не выводя исходный alert; `delete` завершает без действий с кодом `0`;
- оставляет stdout свободным от диагностических сообщений.

**Изменение формата:** исходный журнал из практикума имеет разделители `|`; новая версия дописывает JSON Lines. Старые строки не перезаписываются. [Исторический журнал](../evidence/05-active-response.log) не изменён и не подтверждает запуск новой версии.

При повторном развёртывании каталог `/var/ossec/logs` должен оставаться доверенным: защита файла не заменяет контроль родительского каталога. Файл журнала следует заранее создать с владельцем `root:wazuh` и режимом `0640`, не обнуляя существующий журнал. Ротация и интеграция отдельного журнала в Wazuh в этом примере не реализованы.

## 6. Как повторять проверку

Ниже — команды для последующего запуска **на соответствующих ВМ**, а не результаты текущей проверки репозитория. До применения нужно сохранить резервные копии действующих настроек и сверить восстановленные фрагменты с ними.

```bash
# Manager / Ubuntu: проверка правил и конфигурации перед перезапуском
sudo /var/ossec/bin/wazuh-analysisd -t
sudo /var/ossec/bin/wazuh-execd -t

# Agent / Debian: проверка FIM и наличия правила Auditd
sudo /var/ossec/bin/wazuh-syscheckd -t
sudo auditctl -l

# После успешных проверок и применения согласованных настроек
# Manager / Ubuntu
sudo systemctl restart wazuh-manager
systemctl is-active wazuh-manager

# Agent / Debian
sudo systemctl restart wazuh-agent
systemctl is-active wazuh-agent
sudo tail -n 5 /var/ossec/logs/soc-lab-response.log
```

Далее следует выполнить контролируемое изменение тестового файла и сопоставить alert `100100` с новой записью журнала. Перезапуск служб, установка скрипта и этот сквозной тест при доработке портфолио **не выполнялись**.

В первоначальном практикуме `wazuh-analysisd -t` был выполнен, а короткая искусственная строка в `wazuh-logtest` дала `No decoder matched`. Такой вывод не подтверждает работу правила; фактическое подтверждение первоначальной настройки — событие из Dashboard. Парсинг XML и локальные тесты Python не заменяют проверку движком Wazuh.

Локальные проверки из корня репозитория:

```bash
python3 -m unittest discover -s wazuh-soc-lab/tests -v
python3 -m py_compile wazuh-soc-lab/active-response/soc-lab-response.py
```

Тестовые сообщения синтетические. Они не сохраняются в `evidence/` и не выдаются за телеметрию ВМ.

## 7. Первичные источники

Проверены 2 декабря 2026 года; ссылки `current` со временем могут изменяться.

- [Версия Wazuh 4.14.10](https://documentation.wazuh.com/current/release-notes/release-4-14-10.html).
- [Протокол и типы пользовательских Active Response](https://documentation.wazuh.com/current/user-manual/capabilities/active-response/custom-active-response-scripts.html).
- [Параметр `location`](https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/active-response.html).
- [Параметр `timeout_allowed`](https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/commands.html).

[Обзор проекта](../README.md)
