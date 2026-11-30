"""Запись тревог в JSONL: гасим повторы, но не теряем усиление угрозы."""

from __future__ import annotations

import json
from pathlib import Path

LEVEL_RANK = {"info": 0, "warning": 1, "alert": 2}


class AlertManager:
    def __init__(self, path="data/alerts/alerts.jsonl", cooldown_sec=60):
        self.path = Path(path)
        self.cooldown = cooldown_sec
        self._last = {}          # signature -> (время, ранг уровня)
        self.saved = 0

    def publish(self, decision: dict) -> bool:
        level = decision["level"]
        if level not in ("warning", "alert"):
            return False

        key = decision["signature"]
        now = decision.get("last_seen") or 0
        rank = LEVEL_RANK[level]

        prev = self._last.get(key)
        if prev is not None:
            prev_time, prev_rank = prev
            escalated = rank > prev_rank
            if not escalated and now - prev_time < self.cooldown:
                return False

        self._last[key] = (now, rank)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.path, "a", encoding="utf-8") as f:
            f.write(json.dumps(decision, ensure_ascii=False) + "\n")
        self.saved += 1
        return True