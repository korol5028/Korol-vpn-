import base64
import os
import re
import sys
from urllib.request import Request, urlopen

SOURCES = [
    os.environ.get("TUNPASS_URL", "").strip(),
    "https://sub.vlessfo.ru/vlessforu/working_configs.txt",
]
SCHEMES = ("vless://", "vmess://", "trojan://", "ss://", "ssconf://", "hysteria://", "hysteria2://", "tuic://", "wireguard://", "socks://", "http://")

def fetch(url):
    if not url:
        print("Пропускаю пустой источник TunPass.")
        return ""
    req = Request(url, headers={"User-Agent": "Happ-Auto-Subscription/1.0"})
    with urlopen(req, timeout=40) as response:
        raw = response.read()
    # Подписки часто отдаются обычным текстом или Base64.
    text = raw.decode("utf-8-sig", errors="replace")
    if not any(s in text for s in SCHEMES):
        compact = re.sub(r"\s+", "", text)
        for candidate in (compact, compact + "=" * (-len(compact) % 4)):
            try:
                decoded = base64.b64decode(candidate, validate=False).decode("utf-8-sig", errors="replace")
                if any(s in decoded for s in SCHEMES):
                    return decoded
            except Exception:
                pass
    return text

def extract(text):
    found = []
    for line in text.splitlines():
        line = line.strip().lstrip("\ufeff")
        if not line or line.startswith("#"):
            continue
        # Каждая строка — самостоятельная ссылка конфигурации, не URL подписки.
        if line.startswith(SCHEMES):
            found.append(line)
    return found

def main():
    all_configs = []
    for index, url in enumerate(SOURCES, 1):
        try:
            content = fetch(url)
            configs = extract(content)
            print(f"Источник {index}: найдено конфигураций: {len(configs)}")
            all_configs.extend(configs)
        except Exception as exc:
            print(f"Источник {index}: ошибка загрузки: {exc}", file=sys.stderr)

    # Удаляем точные дубликаты, сохраняя исходный порядок.
    unique = list(dict.fromkeys(all_configs))
    if not unique:
        raise SystemExit("Не найдено ни одной конфигурации. Старый файл оставлен без изменений.")
    output = "\n".join(unique) + "\n"
    with open("subscription.txt", "w", encoding="utf-8", newline="\n") as f:
        f.write(output)
    print(f"Готово: {len(unique)} уникальных конфигураций записано в subscription.txt")

if __name__ == "__main__":
    main()
