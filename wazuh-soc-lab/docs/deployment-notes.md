# Развёртывание Wazuh и проверка настроек

В этом документе собраны **подтверждённые действия и результаты** учебной лаборатории. Это не полный экспорт конфигураций с действующих серверов.

## 1. Состав лаборатории

- **VirtualBox:** изолированная сеть Host-only `192.168.100.0/24` и отдельные адаптеры NAT для доступа к репозиториям.
- **Ubuntu `wasuh-soc`:** Wazuh 4.14.10 (Manager, Indexer, Dashboard, Filebeat) на одной виртуальной машине.
- **Debian 13 `linux-client`:** Wazuh Agent 4.14.10, ID `001`; сбор событий `journald` и аудит `auditd`.

## 2. Мониторинг файлов с определением пользователя (Who-data)

В существующий раздел `<syscheck>` конфигурации агента добавлена строка:

```xml
<directories whodata="yes">/tmp/wazuh-fim-test</directories>
```

После перезапуска агента команда `sudo auditctl -l` показала правило наблюдения, созданное Wazuh:

```text
-w /tmp/wazuh-fim-test -p wa -k wazuh_fim
```

Это означает, что Auditd отслеживает запись и изменение атрибутов в тестовой папке. В реальных событиях Who-data позволил определить пользователя и процесс, а не только факт изменения файла.

## 3. Собственное правило обнаружения

На Wazuh Manager создан файл `/var/ossec/etc/rules/soc_lab_rules.xml` с правилом **100100**, реагирующим на изменение `/tmp/wazuh-fim-test/whodata-test.txt`. Исходный пример доступен в [rules/soc_lab_rules.xml](../rules/soc_lab_rules.xml).

Перед применением выполнена проверка `wazuh-analysisd -t`. Затем правило подтверждено **реальным событием** в Dashboard: ID `100100`, уровень `10`.

## 4. Настройка автоматической реакции (Active Response)

В существующий блок `<ossec_config>` на Wazuh Manager добавлены:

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

Python-скрипт размещён **на Debian** в `/var/ossec/active-response/bin/`. Права — `750`, владелец и группа — `root:wazuh`.

При срабатывании правила `100100` Manager направляет команду агенту, а тот выполняет скрипт и записывает результат в `/var/ossec/logs/soc-lab-response.log`.

В учебном сценарии автоматическая реакция **не блокировала IP-адреса, пользователей или сетевые подключения**.

## 5. Команды проверки

```bash
# Ubuntu — Wazuh Manager
sudo /var/ossec/bin/wazuh-analysisd -t
sudo /var/ossec/bin/wazuh-execd -t
systemctl is-active wazuh-manager

# Debian — Wazuh Agent
sudo /var/ossec/bin/wazuh-syscheckd -t
sudo auditctl -l
systemctl is-active wazuh-agent
sudo tail -n 5 /var/ossec/logs/soc-lab-response.log
```

### Важная особенность тестирования

При передаче короткой искусственной строки в `wazuh-logtest` система ответила `No decoder matched`. Это не стало доказательством работы пользовательского правила. **Фактическое подтверждение** получено позже при изменении файла на Debian и появлении события `100100` в Wazuh Dashboard.

## 6. Ограничения

В документе приведены фрагменты настроек, восстановленные по проведённой практике. Перед повторным использованием нужно сверить их с фактической конфигурацией, сделать резервную копию и проверить синтаксис. Пароли, ключи и полные рабочие конфигурации здесь не публикуются.
