#!/usr/bin/env python3
"""
Собирает sub.json для Happ: несколько мульти-прокси (балансировщик leastPing)
из серверов нескольких публичных подписок.
Только стандартная библиотека Python 3.9+.
"""
import base64
import json
import os
import re
import sys
import urllib.request
from urllib.parse import parse_qs, unquote, urlparse

BRAND = "vlessforu"
# Профили подписок: файл, макс. серверов в группе, макс. в «Автовыборе», интервал проверки пинга.
PROFILES = [
    {"file": "sub.json", "max_group": 30, "auto_max": 40, "probe": "1m"},
]
UA = "Happ/2.7.0"

SOURCES = {
    "vlessforu": "https://sub.vlessfo.ru/vlessforu/working_configs.txt",
    "akres": "https://github.com/theakres/VPN/raw/main/all",
    "cezmega": (
        "https://raw.githubusercontent.com/4harbediayartem-cmd/CEZMEGA/refs/heads/main/"
        "%D0%A6%D0%B5%D0%B7%D0%B0%D1%80%D1%8C%20%D0%9B%D1%83%D1%87%D1%88%D0%B8%D0%B9%20"
        "%D0%B1%D1%8B%D1%81%D1%82%D1%80%D1%8B%D0%B9%20%D0%B2%D0%BF%D0%BD"
    ),
    # из этой подписки берём только «глушилки» — они добавляются во все LTE-группы
    "tgmansion": "https://tgmansion.fun/sub/4a37e8e90b4f8331",
}

# --------------------------------------------------------------------------
# Определение страны / LTE
# --------------------------------------------------------------------------
FLAG_RE = re.compile("[\U0001F1E6-\U0001F1FF]{2}")
KEYWORDS = {
    "NL": ["netherlands", "amsterdam", "нидерланд", "голланд"],
    "DE": ["germany", "frankfurt", "германи"],
    "GB": ["united kingdom", "great britain", "london", "великобритан", "англия"],
}


def country(name: str) -> str:
    m = FLAG_RE.findall(name)
    if m:
        return "".join(chr(ord(c) - 0x1F1E6 + 65) for c in m[-1])
    low = name.lower()
    for cc, words in KEYWORDS.items():
        if any(w in low for w in words):
            return cc
    return ""


def is_jammer(s) -> bool:
    """«Глушилки» — серверы с таким словом в названии."""
    n = s["name"].lower()
    return "глушил" in n or "jammer" in n


def is_lte(s) -> bool:
    n = s["name"].lower()
    return "lte" in n or "5g" in n or "лте" in n


# --------------------------------------------------------------------------
# Группы (мульти-прокси): (название, источник, фильтр, (номер части, всего частей))
# --------------------------------------------------------------------------
AUTO_NAME = "🌐 Автовыбор"  # общий мульти-прокси из всех обычных (не LTE) групп

GROUPS = [
    ("🇳🇱 Нидерланды", "vlessforu", lambda s: not is_lte(s) and s["cc"] == "NL", None),
    ("🇩🇪 Германия", "vlessforu", lambda s: not is_lte(s) and s["cc"] == "DE", None),
    ("🇷🇺 Россия", "akres", lambda s: True, None),
    ("🇬🇧 Великобритания", "cezmega", lambda s: not is_lte(s) and s["cc"] == "GB", None),
    # LTE — внизу списка
    ("🇪🇺 LTE 1", "vlessforu", is_lte, (0, 2)),
    ("🇪🇺 LTE 2", "vlessforu", is_lte, (1, 2)),
    ("🇪🇺 LTE 3", "cezmega", is_lte, None),
]
LTE_NAMES = {"🇪🇺 LTE 1", "🇪🇺 LTE 2", "🇪🇺 LTE 3"}

# --------------------------------------------------------------------------
# Загрузка
# --------------------------------------------------------------------------
SCHEMES = ("vless://", "vmess://", "trojan://")


def b64d(s: str) -> str:
    s = s.strip().replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    return base64.b64decode(s).decode("utf-8", "ignore")


def fetch(url: str) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=40) as r:
        return r.read().decode("utf-8", "ignore")


def extract_links(text: str):
    lines = [l.strip() for l in text.splitlines()]
    if not any(l.lower().startswith(SCHEMES) for l in lines):
        try:  # вся подписка может быть в base64
            lines = [l.strip() for l in b64d(text).splitlines()]
        except Exception:
            pass
    return [l for l in lines if l.lower().startswith(SCHEMES)]


# --------------------------------------------------------------------------
# Парсинг ссылок в outbound'ы Xray
# --------------------------------------------------------------------------
def stream_settings(q: dict) -> dict:
    net = q.get("type") or "tcp"
    if net in ("raw", "none"):
        net = "tcp"
    sec = q.get("security") or "none"
    ss = {"network": net, "security": sec}

    if sec == "tls":
        t = {
            "serverName": q.get("sni") or q.get("host") or "",
            "fingerprint": q.get("fp") or "chrome",
        }
        if q.get("alpn"):
            t["alpn"] = [a for a in q["alpn"].split(",") if a]
        if q.get("allowInsecure") == "1" or q.get("insecure") == "1":
            t["allowInsecure"] = True
        ss["tlsSettings"] = t
    elif sec == "reality":
        ss["realitySettings"] = {
            "serverName": q.get("sni", ""),
            "fingerprint": q.get("fp") or "chrome",
            "publicKey": q.get("pbk", ""),
            "shortId": q.get("sid", ""),
            "spiderX": q.get("spx", ""),
        }

    if net == "ws":
        ss["wsSettings"] = {
            "path": q.get("path") or "/",
            "headers": {"Host": q.get("host") or q.get("sni") or ""},
        }
    elif net == "grpc":
        g = {"serviceName": q.get("serviceName", ""), "multiMode": q.get("mode") == "multi"}
        if q.get("authority"):
            g["authority"] = q["authority"]
        ss["grpcSettings"] = g
    elif net == "xhttp":
        x = {
            "path": q.get("path") or "/",
            "host": q.get("host") or "",
            "mode": q.get("mode") or "auto",
        }
        if q.get("extra"):
            try:
                x["extra"] = json.loads(q["extra"])
            except Exception:
                pass
        ss["xhttpSettings"] = x
    elif net == "httpupgrade":
        ss["httpupgradeSettings"] = {"path": q.get("path") or "/", "host": q.get("host") or ""}
    return ss


def parse_vless(link: str):
    u = urlparse(link)
    q = {k: v[0] for k, v in parse_qs(u.query).items()}
    user = {"id": u.username, "encryption": q.get("encryption") or "none"}
    if q.get("flow"):
        user["flow"] = q["flow"]
    out = {
        "protocol": "vless",
        "settings": {"vnext": [{"address": u.hostname, "port": u.port, "users": [user]}]},
        "streamSettings": stream_settings(q),
    }
    return unquote(u.fragment), out


def parse_trojan(link: str):
    u = urlparse(link)
    q = {k: v[0] for k, v in parse_qs(u.query).items()}
    if not q.get("security"):
        q["security"] = "tls"
    out = {
        "protocol": "trojan",
        "settings": {"servers": [{"address": u.hostname, "port": u.port,
                                  "password": unquote(u.username or "")}]},
        "streamSettings": stream_settings(q),
    }
    return unquote(u.fragment), out


def parse_vmess(link: str):
    body, _, frag = link[len("vmess://"):].partition("#")
    d = json.loads(b64d(body))
    net = d.get("net") or "tcp"
    q = {
        "type": net,
        "security": "tls" if d.get("tls") == "tls" else "none",
        "sni": d.get("sni") or d.get("host") or "",
        "host": d.get("host") or "",
        "fp": d.get("fp") or "",
        "alpn": d.get("alpn") or "",
        "path": d.get("path") or "/",
        "serviceName": d.get("path") or "",
    }
    out = {
        "protocol": "vmess",
        "settings": {"vnext": [{
            "address": d["add"],
            "port": int(d["port"]),
            "users": [{"id": d["id"], "alterId": int(d.get("aid") or 0),
                       "security": d.get("scy") or "auto"}],
        }]},
        "streamSettings": stream_settings(q),
    }
    return unquote(frag) or d.get("ps", ""), out


def parse_link(link: str):
    scheme = link.split("://", 1)[0].lower()
    try:
        if scheme == "vless":
            name, out = parse_vless(link)
        elif scheme == "vmess":
            name, out = parse_vmess(link)
        elif scheme == "trojan":
            name, out = parse_trojan(link)
        else:
            return None
        return {"name": name, "cc": country(name), "out": out}
    except Exception as e:
        print(f"[skip] {link[:60]}... ({e})", file=sys.stderr)
        return None


def load_servers(text: str):
    seen, result = set(), []
    for link in extract_links(text):
        s = parse_link(link)
        if not s:
            continue
        key = json.dumps(s["out"], sort_keys=True)
        if key in seen:
            continue
        seen.add(key)
        result.append(s)
    return result


# --------------------------------------------------------------------------
# Сборка мульти-прокси
# --------------------------------------------------------------------------
def build_config(remarks: str, outbounds: list, probe: str = "1m") -> dict:
    for i, o in enumerate(outbounds, 1):
        o["tag"] = f"proxy-{i}"
    return {
        "remarks": remarks,
        "log": {"loglevel": "warning"},
        "dns": {"servers": ["1.1.1.1", "8.8.8.8"]},
        "inbounds": [
            {"tag": "socks", "port": 10808, "listen": "127.0.0.1", "protocol": "socks",
             "settings": {"udp": True},
             "sniffing": {"enabled": True, "destOverride": ["http", "tls"]}},
            {"tag": "http", "port": 10809, "listen": "127.0.0.1", "protocol": "http"},
        ],
        "outbounds": outbounds + [
            {"tag": "direct", "protocol": "freedom"},
            {"tag": "block", "protocol": "blackhole"},
        ],
        "observatory": {
            "subjectSelector": ["proxy-"],
            "probeUrl": "https://www.gstatic.com/generate_204",
            "probeInterval": probe,
            "enableConcurrency": True,
        },
        "routing": {
            "domainStrategy": "AsIs",
            "balancers": [{
                "tag": "balancer",
                "selector": ["proxy-"],
                "strategy": {"type": "leastPing"},
                "fallbackTag": "proxy-1",
            }],
            "rules": [{"type": "field", "inboundTag": ["socks", "http"], "balancerTag": "balancer"}],
        },
    }


def build_profile(profile: dict, loaded: dict):
    out_file = profile["file"]
    max_group, auto_max, probe = profile["max_group"], profile["auto_max"], profile["probe"]
    try:
        with open(out_file, encoding="utf-8") as f:
            prev = {c["remarks"]: c for c in json.load(f)}
    except Exception:
        prev = {}

    result = []
    auto_pool, auto_seen = [], set()
    for remarks, src, flt, part in GROUPS:
        servers = loaded.get(src)
        chosen = []
        if servers is not None:
            chosen = [s for s in servers if flt(s)]
            if part:
                chosen = chosen[part[0]::part[1]]
        if remarks in LTE_NAMES:  # «глушилки» идут в каждую LTE-группу, первыми
            jam = [sv for sv in (loaded.get("tgmansion") or []) if is_jammer(sv)]
            have = {json.dumps(sv["out"], sort_keys=True) for sv in jam}
            chosen = jam + [sv for sv in chosen if json.dumps(sv["out"], sort_keys=True) not in have]
        chosen = chosen[:max_group]
        if chosen:
            outs = [json.loads(json.dumps(s["out"])) for s in chosen]  # свои копии для каждого профиля
            if remarks not in LTE_NAMES:
                for o in outs:  # копии для общего автовыбора
                    key = json.dumps(o, sort_keys=True)
                    if key not in auto_seen:
                        auto_seen.add(key)
                        auto_pool.append(json.loads(key))
            result.append(build_config(remarks, outs, probe))
            print(f"[+] {out_file} | {remarks}: {len(chosen)}")
        elif remarks in prev:  # источник недоступен или пусто — оставляем прошлую версию
            result.append(prev[remarks])
            print(f"[=] {out_file} | {remarks}: оставил прошлую версию")
        else:
            print(f"[-] {out_file} | {remarks}: серверов нет", file=sys.stderr)

    # Автовыбор — первым в списке
    if auto_pool:
        result.insert(0, build_config(AUTO_NAME, auto_pool[:auto_max], probe))
        print(f"[+] {out_file} | {AUTO_NAME}: {min(len(auto_pool), auto_max)}")
    elif AUTO_NAME in prev:
        result.insert(0, prev[AUTO_NAME])

    if not result:
        print(f"[!] {out_file}: нечего записывать, файл не тронут", file=sys.stderr)
        return

    with open(out_file, "w", encoding="utf-8") as f:
        f.write(json.dumps(result, ensure_ascii=False, indent=2) + "\n")


def main():
    loaded = {}
    for name, url in SOURCES.items():
        try:
            loaded[name] = load_servers(fetch(url))
            print(f"[ok] {name}: {len(loaded[name])} серверов")
        except Exception as e:
            print(f"[!] {name}: не загрузился ({e})", file=sys.stderr)
            loaded[name] = None

    for profile in PROFILES:
        build_profile(profile, loaded)


if __name__ == "__main__":
    main()
