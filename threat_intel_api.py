#!/usr/bin/env python3
"""
Источник данных №2 — обращение к внешнему API для проверки репутации IP.

Используется публичный API VirusTotal (v3): эндпоинт
GET https://www.virustotal.com/api/v3/ip_addresses/{ip}

Для реального запроса нужен API-ключ VirusTotal, который указывается
в переменной окружения VT_API_KEY:

    export VT_API_KEY="ваш_ключ"

Если переменная окружения не задана, либо запрос не удался (нет сети,
исчерпан лимит запросов и т.п.), функция автоматически переключается на
локальный РЕЖИМ СИМУЛЯЦИИ: данные о репутации генерируются детерминированно
на основе самого IP-адреса, без обращения к сети. Это сделано, чтобы
скрипт можно было полностью проверить и прогнать без необходимости
регистрировать собственный API-ключ (как и допускает задание: "можно
имитировать действия — главное, чтобы логика была понятна").

В любом режиме функция возвращает единый по структуре результат, поэтому
остальной код анализа не зависит от того, использовался реальный API
или симуляция.
"""

import hashlib
import os
import requests

VT_API_URL = "https://www.virustotal.com/api/v3/ip_addresses/{ip}"
API_TIMEOUT = 5  # секунд


def _simulated_reputation(ip: str) -> dict:
    """
    Детерминированная симуляция ответа VirusTotal на основе хэша IP-адреса.
    Используется, когда реальный API недоступен (нет ключа/сети).
    """
    digest = int(hashlib.sha256(ip.encode()).hexdigest(), 16)
    malicious_votes = digest % 15          # 0..14
    suspicious_votes = (digest // 15) % 5  # 0..4

    return {
        "ip": ip,
        "source": "simulated",
        "malicious_votes": malicious_votes,
        "suspicious_votes": suspicious_votes,
        "is_malicious": malicious_votes >= 5,
    }


def check_ip_reputation(ip: str) -> dict:
    """
    Возвращает репутацию IP-адреса в унифицированном формате:
    {ip, source, malicious_votes, suspicious_votes, is_malicious}.

    source == "virustotal"  -> получено реальным запросом к API;
    source == "simulated"   -> ключ не задан или запрос не удался,
                                использована локальная симуляция.
    """
    api_key = os.environ.get("VT_API_KEY")
    if not api_key:
        return _simulated_reputation(ip)

    try:
        resp = requests.get(
            VT_API_URL.format(ip=ip),
            headers={"x-apikey": api_key},
            timeout=API_TIMEOUT,
        )
        resp.raise_for_status()
        stats = resp.json()["data"]["attributes"]["last_analysis_stats"]
        malicious_votes = stats.get("malicious", 0)
        suspicious_votes = stats.get("suspicious", 0)
        return {
            "ip": ip,
            "source": "virustotal",
            "malicious_votes": malicious_votes,
            "suspicious_votes": suspicious_votes,
            "is_malicious": malicious_votes >= 5,
        }
    except Exception as exc:  # нет сети, неверный ключ, лимит запросов и т.д.
        print(f"[!] Запрос к VirusTotal для {ip} не удался ({exc}); "
              f"используется симуляция.")
        return _simulated_reputation(ip)


if __name__ == "__main__":
    for test_ip in ["185.220.101.7", "8.8.8.8"]:
        print(check_ip_reputation(test_ip))
