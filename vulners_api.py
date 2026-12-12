#!/usr/bin/env python3
"""
Источник данных для Блока А задания повышенной сложности — обращение к
внешнему API Vulners для поиска уязвимостей по обнаруженному ПО/сервису.

Используется поисковый API Vulners (v3):
    GET https://vulners.com/api/v3/burp/software/
        ?software=<название ПО>&version=<версия>&type=software

Нужен API-ключ Vulners, который указывается в переменной окружения
VULNERS_API_KEY (см. .env.example). Если ключ не задан, либо запрос не
удался (нет сети, таймаут, лимит запросов — HTTP 429, и т.п.), функция
логирует проблему и переключается на локальный РЕЖИМ СИМУЛЯЦИИ:
список CVE и CVSS-баллы для данного ПО генерируются детерминированно на
основе названия/версии ПО, без обращения к сети. Это позволяет полностью
проверить и прогнать скрипт без регистрации собственного ключа — как и
допускает задание ("можно имитировать действия — главное, чтобы логика
была понятна").

В любом режиме функция возвращает единый по структуре результат:
{software, source, max_cvss, cve_count, top_cve}.
"""

import hashlib
import logging
import os

import requests

logger = logging.getLogger("threat_monitor.vulners")

VULNERS_API_URL = "https://vulners.com/api/v3/burp/software/"
API_TIMEOUT = 5  # секунд


def _simulated_vulnerabilities(software: str) -> dict:
    """
    Детерминированная симуляция ответа Vulners на основе хэша названия ПО.
    Используется, когда реальный API недоступен (нет ключа/сети/лимит).
    """
    digest = int(hashlib.sha256(software.encode()).hexdigest(), 16)
    max_cvss = round((digest % 101) / 10, 1)        # 0.0..10.0
    cve_count = (digest // 101) % 6                   # 0..5
    year = 2018 + (digest // 1000) % 8
    top_cve = f"CVE-{year}-{10000 + digest % 9000}" if cve_count else None

    return {
        "software": software,
        "source": "simulated",
        "max_cvss": max_cvss,
        "cve_count": cve_count,
        "top_cve": top_cve,
    }


def get_software_vulnerabilities(software: str) -> dict:
    """
    Возвращает информацию об уязвимостях ПО в унифицированном формате:
    {software, source, max_cvss, cve_count, top_cve}.

    source == "vulners"    -> получено реальным запросом к API;
    source == "simulated"  -> ключ не задан или запрос не удался,
                               использована локальная симуляция.

    Любая ошибка источника (нет сети, таймаут, превышение лимита запросов
    HTTP 429, неверный ключ) перехватывается: скрипт не завершается
    аварийно, а продолжает работу с доступными источниками данных.
    """
    api_key = os.environ.get("VULNERS_API_KEY")
    if not api_key:
        logger.info("VULNERS_API_KEY не задан — используется симуляция для %s", software)
        return _simulated_vulnerabilities(software)

    try:
        resp = requests.get(
            VULNERS_API_URL,
            params={"software": software, "type": "software", "apiKey": api_key},
            timeout=API_TIMEOUT,
        )
        if resp.status_code == 429:
            logger.warning(
                "Vulners: превышен лимит запросов (HTTP 429) для %s; используется симуляция.",
                software,
            )
            return _simulated_vulnerabilities(software)

        resp.raise_for_status()
        data = resp.json().get("data", {})
        search = data.get("search", []) or []

        if not search:
            return {
                "software": software,
                "source": "vulners",
                "max_cvss": 0.0,
                "cve_count": 0,
                "top_cve": None,
            }

        scored = []
        for item in search:
            bulletin = item.get("_source", {})
            cvss = (bulletin.get("cvss") or {}).get("score", 0.0)
            scored.append((cvss, bulletin.get("id")))
        scored.sort(reverse=True)
        max_cvss, top_cve = scored[0]

        return {
            "software": software,
            "source": "vulners",
            "max_cvss": float(max_cvss or 0.0),
            "cve_count": len(scored),
            "top_cve": top_cve,
        }

    except requests.exceptions.Timeout:
        logger.warning("Vulners: превышено время ожидания ответа для %s; используется симуляция.", software)
        return _simulated_vulnerabilities(software)
    except requests.exceptions.ConnectionError as exc:
        logger.warning("Vulners: API недоступен для %s (%s); используется симуляция.", software, exc)
        return _simulated_vulnerabilities(software)
    except Exception as exc:  # неверный ключ, неожиданный формат ответа и т.д.
        logger.warning("Vulners: запрос для %s не удался (%s); используется симуляция.", software, exc)
        return _simulated_vulnerabilities(software)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    for sw in ["Apache httpd 2.4.49", "MySQL 5.5.60", "OpenSSH 7.2p2"]:
        print(get_software_vulnerabilities(sw))
