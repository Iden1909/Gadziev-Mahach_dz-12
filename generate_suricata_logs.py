#!/usr/bin/env python3
"""
Генерация тестового файла логов Suricata (формат eve.json) для источника
данных №1 — «логи Suricata» из задания.

Каждая строка файла — отдельный JSON-объект события (как в реальном
eve.json), что позволяет читать файл построчно (JSON Lines).

Среди сгенерированных событий специально заложено несколько IP-адресов,
от которых исходит аномально много запросов (имитация подозрительного/
сканирующего трафика), чтобы было что находить на этапе анализа.
"""

import json
import random
from datetime import datetime, timedelta

random.seed(7)

SIGNATURES = [
    ("ET SCAN Nmap Scripting Engine User-Agent Detected", 2),
    ("ET POLICY SSH session in progress on Unusual Port", 1),
    ("ET EXPLOIT Possible SQL Injection Attempt", 3),
    ("ET WEB_SERVER Possible XSS Attempt in URI", 2),
    ("ET SCAN Potential SSH Scan", 2),
    ("ET TROJAN Generic Trojan Callback Detected", 3),
    ("ET POLICY Suspicious DNS Query to .top TLD", 1),
    ("ET INFO Executable Download from dotted-quad Host", 2),
]

NORMAL_IPS = [f"192.168.1.{i}" for i in range(10, 40)]
# Эти адреса намеренно "шумят" гораздо чаще остальных — имитация
# подозрительного/сканирующего трафика (например, брутфорс или сканер портов).
SUSPICIOUS_IPS = ["185.220.101.7", "45.153.160.2", "103.75.201.4"]

# Сервис/ПО, по которому видно обращение с данного порта. Это "общий
# признак" для корреляции с источником №3 (API Vulners по ПО/сервисам) —
# в задании повышенной сложности (Блок А) требуется сопоставлять данные
# по такому общему признаку между источниками.
PORT_SOFTWARE = {
    22: "OpenSSH 7.2p2",
    80: "Apache httpd 2.4.49",
    443: "Apache httpd 2.4.49",
    3306: "MySQL 5.5.60",
    8080: "Apache Tomcat 9.0.30",
}

# Каждому подозрительному IP закреплено конкретное ПО, к которому он
# преимущественно обращается — чтобы при анализе было что сопоставлять
# через Vulners (уязвимости именно этого ПО).
SUSPICIOUS_IP_TARGET_PORT = {
    "185.220.101.7": 8080,   # Apache Tomcat 9.0.30
    "45.153.160.2": 3306,    # MySQL 5.5.60
    "103.75.201.4": 80,      # Apache httpd 2.4.49
}


def random_event(ts, src_ip, dest_port=None):
    sig, severity = random.choice(SIGNATURES)
    port = dest_port if dest_port is not None else random.choice([22, 80, 443, 3306, 8080])
    return {
        "timestamp": ts.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "+0000",
        "event_type": "alert",
        "src_ip": src_ip,
        "src_port": random.randint(1024, 65535),
        "dest_ip": "10.0.0.5",
        "dest_port": port,
        "proto": random.choice(["TCP", "UDP"]),
        "service": PORT_SOFTWARE.get(port, "unknown"),
        "alert": {
            "signature": sig,
            "severity": severity,
        },
    }


def generate(n_normal=150, n_suspicious_each=40):
    events = []
    start = datetime(2026, 11, 23, 0, 0, 0)

    for i in range(n_normal):
        ts = start + timedelta(seconds=random.randint(0, 20 * 3600))
        events.append(random_event(ts, random.choice(NORMAL_IPS)))

    # Подозрительные IP генерируют заметно больше событий каждый —
    # это и есть сигнал "частого трафика", который должен найти анализ.
    # Большинство их обращений идёт к одному и тому же сервису/порту —
    # это и есть общий признак для корреляции с API Vulners.
    for ip in SUSPICIOUS_IPS:
        target_port = SUSPICIOUS_IP_TARGET_PORT[ip]
        for i in range(n_suspicious_each):
            ts = start + timedelta(seconds=random.randint(0, 20 * 3600))
            port = target_port if random.random() < 0.8 else None
            events.append(random_event(ts, ip, dest_port=port))

    random.shuffle(events)
    return events


if __name__ == "__main__":
    events = generate()
    with open("suricata_eve.json", "w", encoding="utf-8") as f:
        for ev in events:
            f.write(json.dumps(ev, ensure_ascii=False) + "\n")
    print(f"Сгенерировано {len(events)} событий -> suricata_eve.json")
