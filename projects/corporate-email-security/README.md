# Миграция и безопасность корпоративной почты

Corporate Email Migration & Security · Ноябрь 2026

После перебоев у Beget подготовил четыре ящика в Timeweb и переключил приём почты для действующего домена.

## Ход работы

Добавил домен в Timeweb и запустил импорт переписки по IMAP. В действующей DNS-зоне изменил MX и SPF, опубликовал открытый ключ DKIM, исправил имя записи селектора и настроил DMARC в режиме наблюдения. Регистрация домена и авторитетные NS сохранились.

```mermaid
flowchart TD
  Client[Thunderbird] <-->|IMAP и SMTP с TLS| Host[Timeweb]
  External[Внешний почтовый сервер] -->|Запрос MX и TXT| DNS[Авторитетный DNS]
  External <-->|SMTP| Host
```

## Результат

Интерфейс подтвердил импорт одного ящика. Статус второго остался открытым. Тестовое исходящее письмо дошло до получателя и попало в спам. Заголовки для проверки SPF, DKIM и DMARC не сохранились. Для Thunderbird подобрал параметры IMAP и SMTP, полная проверка клиента и четырёх ящиков оставалась следующим шагом.

На практике разделил три проверки: куда направляется входящая почта, как получатель проверяет отправителя и в какую папку попадает доставленное письмо. SPF задаёт разрешённые источники отправки, DKIM позволяет проверить подпись. DMARC учитывает соответствие домена SPF или DKIM адресу в поле From. Политика p=none служит для наблюдения.

## Технический пример

Обезличенные примеры формата записей. Селектор, узлы и значения условны.

```dns
example.com.                  IN MX  10 mx.example.com.
example.com.                  IN TXT "v=spf1 mx ~all"
mail._domainkey.example.com.  IN TXT "v=DKIM1; k=rsa; p=PUBLIC_KEY_PLACEHOLDER"
_dmarc.example.com.           IN TXT "v=DMARC1; p=none"
```

Команды PowerShell для проверки опубликованных записей и доступности портов.

```powershell
Resolve-DnsName example.com -Type MX
Resolve-DnsName example.com -Type TXT
Resolve-DnsName mail._domainkey.example.com -Type TXT
Resolve-DnsName _dmarc.example.com -Type TXT
Test-NetConnection imap.example.com -Port 993
Test-NetConnection smtp.example.com -Port 465
```
