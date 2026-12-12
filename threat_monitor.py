#!/usr/bin/env python3
"""
Автоматизированный мониторинг и реагирование на угрозы.

Базовое задание объединяет два источника данных:
  1) логи Suricata (suricata_eve.json) — события сетевой безопасности;
  2) внешний API VirusTotal (threat_intel_api.py) — репутация IP
     (с автоматическим fallback на симуляцию, если нет ключа/сети).

Задание повышенной сложности (см. README.md, раздел «Задание повышенной
сложности») добавляет:
  Блок А — третий источник, API Vulners (vulners_api.py), корреляцию
           данных по общему признаку (IP <-> обнаруженное на нём ПО),
           расчёт risk score (risk_engine.py), уровни риска и
           дифференцированное реагирование, доп. график по уровням риска.
  Блок Б — настройки вне кода (config.yaml + .env), параметры командной
           строки (argparse), устойчивую обработку ошибок источников,
           журналирование через logging, автотесты (tests/).

Этапы работы:
  1. Сбор данных      -> load_suricata_log()
  2. Анализ данных     -> find_high_severity_events(), find_suspicious_ips(),
                          enrich_with_threat_intel()
  3. Реагирование      -> react_to_threats()
  4. Отчёт + график     -> save_report(), plot_top_suspicious_ips(),
                          plot_risk_distribution()
"""

import json
import logging

import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns

from config import load_settings
from threat_intel_api import check_ip_reputation
from vulners_api import get_software_vulnerabilities
from risk_engine import compute_risk_score, risk_level, RISK_LEVELS

logger = logging.getLogger("threat_monitor")

EXPECTED_COLUMNS = [
    "timestamp", "event_type", "src_ip", "src_port", "dest_ip", "dest_port",
    "proto", "service", "alert.signature", "alert.severity",
]


# ---------------------------------------------------------------------------
# Этап 1. Сбор данных
# ---------------------------------------------------------------------------

def load_suricata_log(path: str) -> pd.DataFrame:
    """
    Загружает события из лога Suricata (построчный JSON) в DataFrame.

    Обработка ошибок (Блок Б): если файл отсутствует или повреждён
    (нечитаемая строка, битый JSON), скрипт НЕ завершается аварийно —
    выводит сообщение о проблеме в журнал и продолжает работу с пустым
    набором данных по этому источнику (анализ по второму источнику,
    VirusTotal/Vulners, при этом всё равно может быть выполнен, если он
    доступен).
    """
    records = []
    try:
        with open(path, "r", encoding="utf-8") as f:
            for line_no, line in enumerate(f, start=1):
                line = line.strip()
                if not line:
                    continue
                try:
                    records.append(json.loads(line))
                except json.JSONDecodeError as exc:
                    logger.warning(
                        "Повреждена строка %s в %s (%s) — строка пропущена.",
                        line_no, path, exc,
                    )
    except FileNotFoundError:
        logger.error(
            "Файл логов %s не найден. Продолжаю работу без данных источника "
            "Suricata; результат будет опираться на доступные источники.",
            path,
        )
        return pd.DataFrame(columns=EXPECTED_COLUMNS)
    except OSError as exc:
        logger.error("Не удалось открыть файл логов %s (%s). Источник пропущен.", path, exc)
        return pd.DataFrame(columns=EXPECTED_COLUMNS)

    if not records:
        logger.warning("Файл логов %s не содержит валидных событий.", path)
        return pd.DataFrame(columns=EXPECTED_COLUMNS)

    df = pd.json_normalize(records)
    df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce")
    return df


# ---------------------------------------------------------------------------
# Этап 2. Анализ данных
# ---------------------------------------------------------------------------

def find_high_severity_events(df: pd.DataFrame, threshold: int) -> pd.DataFrame:
    """Находит события с высокой степенью опасности (аналог высокого CVSS)."""
    if df.empty or "alert.severity" not in df.columns:
        return df
    return df[df["alert.severity"] <= threshold]


def find_suspicious_ips(df: pd.DataFrame, threshold: int) -> pd.Series:
    """
    Находит IP-адреса с аномально частым трафиком (потенциальное
    сканирование/брутфорс): считает число событий на src_ip и отбирает
    те, что превышают порог.
    """
    if df.empty or "src_ip" not in df.columns:
        return pd.Series(dtype=int)
    counts = df["src_ip"].value_counts()
    return counts[counts > threshold]


def dominant_service(df: pd.DataFrame, ip: str) -> str:
    """
    Общий признак для корреляции источников (Блок А): определяет, к
    какому ПО/сервису данный IP обращался чаще всего, чтобы затем
    проверить именно это ПО через Vulners.
    """
    if df.empty or "service" not in df.columns:
        return "unknown"
    subset = df[df["src_ip"] == ip]["service"]
    if subset.empty:
        return "unknown"
    return subset.value_counts().idxmax()


def enrich_with_threat_intel(suspicious_ips: pd.Series, df: pd.DataFrame) -> list:
    """
    Для каждого подозрительного по трафику IP:
      - запрашивает репутацию IP через VirusTotal (источник №2);
      - определяет сервис/ПО, к которому IP чаще всего обращался, и
        проверяет его через Vulners (источник №3, Блок А) — это и есть
        сопоставление данных по общему признаку (IP <-> ПО);
      - рассчитывает итоговый risk score и уровень риска.
    """
    enriched = []
    for ip, event_count in suspicious_ips.items():
        reputation = check_ip_reputation(ip)
        service = dominant_service(df, ip)
        vuln_info = get_software_vulnerabilities(service)

        score = compute_risk_score(
            max_cvss=vuln_info["max_cvss"],
            malicious_votes=reputation["malicious_votes"],
            event_count=int(event_count),
        )
        level = risk_level(score)

        enriched.append({
            "ip": ip,
            "event_count": int(event_count),
            "reputation_source": reputation["source"],
            "malicious_votes": reputation["malicious_votes"],
            "suspicious_votes": reputation["suspicious_votes"],
            "is_malicious": reputation["is_malicious"],
            "service": service,
            "vuln_source": vuln_info["source"],
            "max_cvss": vuln_info["max_cvss"],
            "top_cve": vuln_info["top_cve"],
            "risk_score": score,
            "risk_level": level,
        })
    return enriched


# ---------------------------------------------------------------------------
# Этап 3. Реагирование на угрозы
# ---------------------------------------------------------------------------

def send_notification(message: str):
    """
    Имитация отправки уведомления (например, в Telegram или на email).
    Реального сетевого взаимодействия не выполняется — только вывод
    в консоль и журнал, как и допускает задание.
    """
    logger.info("[NOTIFY] (имитация отправки уведомления) %s", message)


def react_to_threats(enriched_ips: list):
    """
    Реагирование, дифференцированное по уровню риска (Блок А):
      критический    -> имитация блокировки IP + уведомление;
      высокий        -> только уведомление;
      средний/низкий -> событие только записывается в журнал (logging),
                        без блокировки и уведомления.
    """
    for item in enriched_ips:
        level = item["risk_level"]
        if level == "критический":
            logger.warning(
                "[BLOCK] (имитация) Блокировка IP %s: risk_score=%s, "
                "%s событий, CVSS=%s (%s), %s вредоносных votes (%s).",
                item["ip"], item["risk_score"], item["event_count"],
                item["max_cvss"], item["top_cve"] or "-",
                item["malicious_votes"], item["reputation_source"],
            )
            send_notification(
                f"Критическая угроза: IP {item['ip']} заблокирован (имитация), "
                f"risk_score={item['risk_score']}."
            )
        elif level == "высокий":
            send_notification(
                f"Высокий риск: IP {item['ip']} демонстрирует подозрительную "
                f"активность, risk_score={item['risk_score']} (без блокировки)."
            )
        else:
            # средний / низкий риск — только запись события в журнал
            logger.info(
                "[LOG] IP %s: уровень риска '%s' (risk_score=%s) — событие "
                "зафиксировано в журнале, активных мер не предпринято.",
                item["ip"], level, item["risk_score"],
            )


# ---------------------------------------------------------------------------
# Этап 4. Формирование отчёта и визуализация
# ---------------------------------------------------------------------------

def save_report(enriched_ips: list, high_severity_df: pd.DataFrame, settings: dict):
    """Сохраняет результаты анализа в JSON и/или CSV (согласно settings['report_format'])."""
    report = {
        "suspicious_ips": enriched_ips,
        "high_severity_event_count": int(len(high_severity_df)),
        "high_severity_signatures": (
            high_severity_df["alert.signature"].value_counts().to_dict()
            if not high_severity_df.empty and "alert.signature" in high_severity_df.columns
            else {}
        ),
    }

    fmt = settings.get("report_format", "both")

    if fmt in ("json", "both"):
        with open(settings["report_json"], "w", encoding="utf-8") as f:
            json.dump(report, f, ensure_ascii=False, indent=2)
        logger.info("Отчёт сохранён в %s", settings["report_json"])

    if fmt in ("csv", "both"):
        pd.DataFrame(enriched_ips).to_csv(settings["report_csv"], index=False, encoding="utf-8")
        logger.info("Отчёт сохранён в %s", settings["report_csv"])


def plot_top_suspicious_ips(enriched_ips: list, out_file: str):
    """Строит график топ-5 подозрительных IP по числу событий."""
    if not enriched_ips:
        logger.warning("Нет подозрительных IP для построения графика %s — график пропущен.", out_file)
        return

    df = pd.DataFrame(enriched_ips).sort_values("event_count", ascending=False).head(5)

    sns.set_theme(style="whitegrid")
    plt.figure(figsize=(9, 5.5))
    colors = ["#c0392b" if m else "#2980b9" for m in df["is_malicious"]]
    ax = sns.barplot(x="event_count", y="ip", data=df, palette=colors, hue="ip", legend=False)
    ax.set_title("Топ-5 подозрительных IP по числу событий", fontsize=13, loc="left")
    ax.set_xlabel("Количество событий")
    ax.set_ylabel("IP-адрес")

    for i, v in enumerate(df["event_count"]):
        ax.text(v + 0.5, i, str(v), va="center", fontsize=9)

    plt.tight_layout()
    plt.savefig(out_file, dpi=150)
    plt.close()
    logger.info("График сохранён в %s", out_file)


def plot_risk_distribution(enriched_ips: list, out_file: str):
    """
    Блок А: строит график распределения угроз по уровням риска
    (низкий / средний / высокий / критический).
    """
    if not enriched_ips:
        logger.warning("Нет данных для графика распределения по уровням риска %s — пропущен.", out_file)
        return

    df = pd.DataFrame(enriched_ips)
    counts = df["risk_level"].value_counts().reindex(RISK_LEVELS, fill_value=0)

    level_colors = {
        "низкий": "#2ecc71",
        "средний": "#f1c40f",
        "высокий": "#e67e22",
        "критический": "#c0392b",
    }

    sns.set_theme(style="whitegrid")
    plt.figure(figsize=(7, 5))
    ax = sns.barplot(
        x=counts.index, y=counts.values,
        hue=counts.index, palette=[level_colors[l] for l in counts.index], legend=False,
    )
    ax.set_title("Распределение угроз по уровням риска", fontsize=13, loc="left")
    ax.set_xlabel("Уровень риска")
    ax.set_ylabel("Количество угроз")

    for i, v in enumerate(counts.values):
        ax.text(i, v + 0.05, str(v), ha="center", fontsize=10)

    plt.tight_layout()
    plt.savefig(out_file, dpi=150)
    plt.close()
    logger.info("График распределения по уровням риска сохранён в %s", out_file)


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------

def main(argv=None):
    settings = load_settings(argv)

    logging.basicConfig(
        level=getattr(logging, settings["log_level"]),
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        handlers=[
            logging.FileHandler("threat_monitor.log", encoding="utf-8"),
            logging.StreamHandler(),
        ],
    )

    logger.info("=" * 70)
    logger.info("Автоматизированный мониторинг и реагирование на угрозы")
    logger.info("=" * 70)

    # Этап 1. Сбор данных
    df = load_suricata_log(settings["log_file"])
    logger.info("Загружено %s событий из %s (источник №1: логи Suricata)", len(df), settings["log_file"])

    # Этап 2. Анализ данных
    high_severity = find_high_severity_events(df, settings["high_severity_threshold"])
    logger.info(
        "Найдено %s событий высокой степени опасности (severity <= %s)",
        len(high_severity), settings["high_severity_threshold"],
    )

    suspicious_ips = find_suspicious_ips(df, settings["suspicious_request_threshold"])
    logger.info(
        "Найдено %s IP с подозрительно частым трафиком (> %s событий)",
        len(suspicious_ips), settings["suspicious_request_threshold"],
    )

    logger.info(
        "Обогащение данных через VirusTotal (источник №2) и Vulners "
        "(источник №3, корреляция по ПО/сервису, Блок А)..."
    )
    enriched_ips = enrich_with_threat_intel(suspicious_ips, df)
    for item in enriched_ips:
        logger.info("  %s", item)

    # Этап 3. Реагирование
    logger.info("Реагирование на угрозы (дифференцированное по уровню риска):")
    react_to_threats(enriched_ips)

    # Этап 4. Отчёт и визуализация
    save_report(enriched_ips, high_severity, settings)
    plot_top_suspicious_ips(enriched_ips, settings["chart_file"])
    plot_risk_distribution(enriched_ips, settings["risk_chart_file"])

    logger.info("Мониторинг завершён.")
    return enriched_ips


if __name__ == "__main__":
    main()
