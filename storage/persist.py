"""Сохранение профилей и решений движка в SQLite."""

from __future__ import annotations

from storage import db


VENDORS = {
    "0x004C": "Apple",
    "0x0075": "Samsung",
    "0x0006": "Microsoft",
    "0x0D23": "Gree",
    "0x07D0": "Tuya",
    "0x00E0": "Google",
}


def normalize_company_id(cid: str) -> str:
    """Приводит company_id к формату 0x00XX."""
    cid = str(cid).upper()
    if cid.startswith("0X"):
        cid = cid[2:]
    return f"0x{cid.zfill(4)}"


def vendor_of(snapshot: dict) -> str:
    """Определяет производителя по manufacturer_data."""
    mfg = snapshot.get("manufacturer_data", {})
    for cid in mfg:
        cid_norm = normalize_company_id(cid)
        if cid_norm in VENDORS:
            return VENDORS[cid_norm]
    return "Unknown"


def save_profiles(profiles: list) -> int:
    """Сохраняет список профилей в БД. Возвращает число записей."""
    saved = 0
    with db.connect() as c:
        for p in profiles:
            db.upsert_device(c, p, vendor_of(p.stable_snapshot or {}))
            db.observe(c, p)
            saved += 1
    return saved


def save_decisions(decisions: list) -> int:
    """Сохраняет решения движка в БД как тревоги."""
    saved = 0
    with db.connect() as c:
        for d in decisions:
            if d["level"] == "none":
                db.auto_resolve(c, d["signature"])
                continue
            if db.upsert_alert(c, d):
                saved += 1
    return saved