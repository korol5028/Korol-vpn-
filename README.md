# Happ Auto Subscription

Автоматически объединяет серверные URI из TunPass и VlessForu в один файл `subscription.txt`.

## Настройка

1. Загрузи все файлы из этого архива в корень репозитория `korol5028/Happ-Auto-Subscription`.
2. Открой **Settings → Secrets and variables → Actions → New repository secret**.
3. Имя секрета: `TUNPASS_URL`.
4. В значение вставь полный URL подписки TunPass (включая `key`).
   URL хранится в секрете, а не в открытом коде репозитория.
5. Открой **Actions → Update Happ subscription → Run workflow** для первого запуска.

Дальше GitHub Actions будет запускать обновление примерно каждые 30 минут.

## Результат

После успешного запуска появится `subscription.txt` в корне репозитория.
Ссылка для Happ:
`https://raw.githubusercontent.com/korol5028/Happ-Auto-Subscription/main/subscription.txt`

## Важно

- Объединяются только отдельные строки конфигураций: `vless://`, `vmess://`, `trojan://`, `ss://`, `hysteria://`, `hysteria2://`, `tuic://` и другие поддерживаемые URI.
- Ссылки на веб-страницы и URL подписок не добавляются в итоговый список как серверы.
- Точные дубликаты удаляются, исходные параметры серверов сохраняются.
- Если оба источника не дали ни одной конфигурации, старый `subscription.txt` не перезаписывается.
- Первый источник TunPass должен отдавать текстовую подписку или Base64 со строками конфигураций. Если TunPass отдаёт другой формат (например, JSON), понадобится адаптация парсера.
