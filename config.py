#!/usr/bin/env python3
"""
Загрузка настроек и параметров командной строки — Блок Б задания
повышенной сложности.

Приоритет настроек (от низшего к высшему):
    значения по умолчанию в коде  →  config.yaml  →  .env (ключи API)
    →  аргументы командной строки (argparse)

Ключи API (VT_API_KEY, VULNERS_API_KEY) хранятся вне кода — в файле
.env (не публикуется в репозитории, см. .gitignore); в репозитории
размещается только пример .env.example. Пути к логам и пороговые
значения хранятся в config.yaml и могут быть переопределены через
командную строку.
"""

import argparse
import logging
import os

import yaml
from dotenv import load_dotenv

logger = logging.getLogger("threat_monitor.config")

DEFAULTS = {
    "log_file": "suricata_eve.json",
    "report_json": "threat_report.json",
    "report_csv": "threat_report.csv",
    "chart_file": "threat_report_chart.png",
    "risk_chart_file": "threat_report_risk_levels.png",
    "high_severity_threshold": 2,
    "suspicious_request_threshold": 20,
    "cvss_threshold": 7.0,
    "report_format": "both",
}


def _load_yaml_config(path: str = "config.yaml") -> dict:
    """Загружает config.yaml. При отсутствии/повреждении файла — не
    завершает работу аварийно, а продолжает со значениями по умолчанию."""
    if not os.path.exists(path):
        logger.warning("Файл настроек %s не найден — используются значения по умолчанию.", path)
        return {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f) or {}
        if not isinstance(data, dict):
            raise ValueError("корневой элемент config.yaml должен быть словарём")
        return data
    except Exception as exc:
        logger.warning("Не удалось прочитать %s (%s) — используются значения по умолчанию.", path, exc)
        return {}


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Автоматизированный мониторинг и реагирование на угрозы"
    )
    parser.add_argument("--log-file", dest="log_file", help="путь к файлу логов Suricata (eve.json)")
    parser.add_argument("--config", dest="config_path", default="config.yaml", help="путь к config.yaml")
    parser.add_argument(
        "--cvss-threshold", dest="cvss_threshold", type=float,
        help="порог CVSS-балла ПО для отметки значимых уязвимостей",
    )
    parser.add_argument(
        "--suspicious-threshold", dest="suspicious_request_threshold", type=int,
        help="порог числа событий, после которого IP считается подозрительным",
    )
    parser.add_argument(
        "--report-format", dest="report_format", choices=["json", "csv", "both"],
        help="формат отчёта: json, csv или both",
    )
    parser.add_argument(
        "--log-level", dest="log_level", default="INFO",
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
        help="уровень логирования (модуль logging)",
    )
    return parser


def load_settings(argv=None) -> dict:
    """
    Собирает итоговые настройки: значения по умолчанию, затем config.yaml,
    затем .env (ключи API), затем аргументы командной строки — каждый
    следующий слой переопределяет предыдущий.
    """
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    settings = dict(DEFAULTS)
    settings.update(_load_yaml_config(args.config_path))

    # .env хранит только ключи API, не пути/пороги — грузим отдельно
    load_dotenv()
    settings["vt_api_key"] = os.environ.get("VT_API_KEY") or None
    settings["vulners_api_key"] = os.environ.get("VULNERS_API_KEY") or None

    for key in ("log_file", "cvss_threshold", "suspicious_request_threshold", "report_format"):
        value = getattr(args, key, None)
        if value is not None:
            settings[key] = value

    settings["log_level"] = args.log_level
    return settings
