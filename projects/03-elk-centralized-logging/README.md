# 03. Централизованный сбор и анализ логов — ELK

**Направление:** SIEM / Log Management · **Технологии:** Debian, Cisco IOS, SSH, rsyslog, Elasticsearch, Kibana, GNS3.

## Задача

Собрать учебную сеть и организовать передачу событий от маршрутизатора Cisco и Linux-хоста на центральный сервер. Проверить, что события SSH можно не только сохранить в журнале, но и найти через Kibana по имени пользователя или устройства.

## Архитектура

```mermaid
flowchart LR
  Cisco["Маршрутизатор Cisco"] -->|"syslog / local5"| Logs["Debian: rsyslog"]
  Debian["Debian-клиент"] -->|"syslog"| Logs
  Logs --> Elastic["Elasticsearch / индексы событий"]
  Elastic --> Kibana["Kibana / Discover"]
```

## Реализация и подтверждения

- Собрана топология GNS3 с Cisco и Debian.
- На Cisco настроены SSHv2, временные метки и отправка syslog.
- На Debian проверены сетевое соединение с сервером ELK и SSH-подключение к Cisco.
- В учебном отчёте приведены команды `show ip ssh`, `show run | section logging`, `curl localhost:9200/_cat/indices?v`, `ss -tunlp` и фрагменты файла журнала.
- На скриншотах **Kibana Discover** видны результаты поиска по имени пользователя и имени Cisco-маршрутизатора: события действительно попали в индекс и доступны для анализа.

В Kibana Discover нашёл записи по пользователю и маршрутизатору. Два запроса вернули 7 и 313 результатов.

![Результаты поиска событий в Kibana — фрагмент исходного отчёта](evidence/elk-kibana-discover.png)

## Итог

Продемонстрирована работа цепочки **источник → syslog/rsyslog → Elasticsearch → Kibana**. Это учебный пример централизованного журналирования, дополняющий проект Wazuh.

[Все проекты](../../README.md)
