"""
Автотесты для risk_engine.py (Блок Б: не менее трёх автотестов, все
должны успешно проходить).

Запуск: pytest tests/ -v   (из корня проекта /tmp/lab_work4)
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from risk_engine import compute_risk_score, risk_level


def test_compute_risk_score_zero_factors_gives_zero_score():
    score = compute_risk_score(max_cvss=0.0, malicious_votes=0, event_count=0)
    assert score == 0.0


def test_compute_risk_score_max_factors_gives_max_score():
    score = compute_risk_score(max_cvss=10.0, malicious_votes=14, event_count=50)
    assert score == 10.0


def test_compute_risk_score_clamps_out_of_range_inputs():
    # malicious_votes и event_count выше допустимых пределов не должны
    # «переполнять» формулу — результат всё равно не выше 10.
    score = compute_risk_score(max_cvss=25.0, malicious_votes=999, event_count=999)
    assert score == 10.0


def test_risk_level_thresholds():
    assert risk_level(0.0) == "низкий"
    assert risk_level(2.9) == "низкий"
    assert risk_level(3.0) == "средний"
    assert risk_level(5.9) == "средний"
    assert risk_level(6.0) == "высокий"
    assert risk_level(7.9) == "высокий"
    assert risk_level(8.0) == "критический"
    assert risk_level(10.0) == "критический"


def test_compute_risk_score_weights_cvss_most_heavily():
    # При равных остальных факторах увеличение только CVSS должно расти
    # оценку риска сильнее, чем увеличение только votes — т.к. вес CVSS
    # в формуле (0.5) выше, чем у votes (0.3).
    base = compute_risk_score(max_cvss=0.0, malicious_votes=0, event_count=0)
    cvss_boost = compute_risk_score(max_cvss=10.0, malicious_votes=0, event_count=0)
    votes_boost = compute_risk_score(max_cvss=0.0, malicious_votes=14, event_count=0)
    assert cvss_boost - base > votes_boost - base
