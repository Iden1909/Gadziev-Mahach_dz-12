#!/usr/bin/env python3
"""
Расчёт итоговой оценки риска (risk score) и уровня риска для угрозы —
Блок А задания повышенной сложности.

Формула (описана также в README.md):

    risk_score = 0.5 * max_cvss                      (0..10, вес 50%)
                + 0.3 * (malicious_votes / 14 * 10)   (0..10, вес 30%)
                + 0.2 * min(event_count / 50, 1) * 10 (0..10, вес 20%)

Учитываются три фактора (требуется не менее двух):
  1. CVSS-балл уязвимости обнаруженного ПО (источник — Vulners);
  2. число срабатываний антивирусов/детекторов в VirusTotal для IP;
  3. частота событий данного IP в логах Suricata (нормированная к 50
     событиям, дальше считается максимальной частотой).

Итоговый risk_score находится в диапазоне 0..10 и переводится в один из
четырёх уровней риска.
"""

MAX_MALICIOUS_VOTES = 14   # максимум для _simulated_reputation() в threat_intel_api.py
EVENT_COUNT_CAP = 50        # частота событий, после которой фактор считается максимальным

RISK_LEVELS = ("низкий", "средний", "высокий", "критический")


def compute_risk_score(max_cvss: float, malicious_votes: int, event_count: int) -> float:
    """
    Рассчитывает итоговую оценку риска по формуле, объединяющей три
    фактора: CVSS-балл ПО, число вредоносных votes в VirusTotal и частоту
    событий в логах. Возвращает число от 0 до 10 (округлённое до 1 знака).
    """
    cvss_component = max(0.0, min(max_cvss, 10.0))
    votes_component = max(0.0, min(malicious_votes, MAX_MALICIOUS_VOTES)) / MAX_MALICIOUS_VOTES * 10
    freq_component = min(event_count, EVENT_COUNT_CAP) / EVENT_COUNT_CAP * 10

    score = 0.5 * cvss_component + 0.3 * votes_component + 0.2 * freq_component
    return round(score, 1)


def risk_level(score: float) -> str:
    """
    Переводит числовую оценку риска (0..10) в один из уровней:
    низкий / средний / высокий / критический.
    """
    if score >= 8.0:
        return "критический"
    if score >= 6.0:
        return "высокий"
    if score >= 3.0:
        return "средний"
    return "низкий"


if __name__ == "__main__":
    examples = [
        (9.8, 12, 40),
        (5.0, 6, 25),
        (2.0, 1, 5),
        (0.0, 0, 0),
    ]
    for cvss, votes, count in examples:
        s = compute_risk_score(cvss, votes, count)
        print(f"cvss={cvss} votes={votes} count={count} -> score={s} level={risk_level(s)}")
