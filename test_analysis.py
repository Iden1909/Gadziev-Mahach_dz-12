"""
Автотесты для функций анализа в threat_monitor.py: find_suspicious_ips,
find_high_severity_events и обработка отсутствующего/повреждённого
файла логов (Блок Б: устойчивость к ошибкам источников данных).
"""

import json
import os
import sys

import pandas as pd

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from threat_monitor import find_suspicious_ips, find_high_severity_events, load_suricata_log


def _sample_df():
    return pd.DataFrame({
        "src_ip": ["1.1.1.1"] * 25 + ["2.2.2.2"] * 5,
        "alert.severity": [2] * 25 + [3] * 5,
        "alert.signature": ["sig-a"] * 25 + ["sig-b"] * 5,
    })


def test_find_suspicious_ips_detects_high_frequency_ip():
    df = _sample_df()
    result = find_suspicious_ips(df, threshold=20)
    assert "1.1.1.1" in result.index
    assert "2.2.2.2" not in result.index
    assert result["1.1.1.1"] == 25


def test_find_high_severity_events_filters_by_threshold():
    df = _sample_df()
    result = find_high_severity_events(df, threshold=2)
    assert len(result) == 25
    assert (result["alert.severity"] <= 2).all()


def test_load_suricata_log_missing_file_returns_empty_dataframe_without_crashing():
    # Обработка ошибок: отсутствующий файл логов не должен приводить к
    # аварийному завершению скрипта — должен вернуться пустой DataFrame.
    df = load_suricata_log("/tmp/this_file_does_not_exist_12345.json")
    assert df.empty


def test_load_suricata_log_skips_corrupted_lines(tmp_path):
    # Обработка ошибок: повреждённая строка в логе пропускается, а не
    # приводит к падению всего скрипта; валидные строки читаются.
    log_path = tmp_path / "broken_eve.json"
    valid_event = {"timestamp": "2026-01-01T00:00:00.000+0000", "src_ip": "9.9.9.9", "alert": {"severity": 1}}
    with open(log_path, "w", encoding="utf-8") as f:
        f.write(json.dumps(valid_event) + "\n")
        f.write("{not valid json\n")
        f.write(json.dumps(valid_event) + "\n")

    df = load_suricata_log(str(log_path))
    assert len(df) == 2
    assert (df["src_ip"] == "9.9.9.9").all()
