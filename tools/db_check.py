"""Диагностика SQLite: состояние devices и device_macs."""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from storage import db


def main():
    db.init_db()

    with db.connect() as c:
        devices = c.execute(
            "SELECT signature, name, vendor, packet_count, unique_macs "
            "FROM devices ORDER BY packet_count DESC"
        ).fetchall()

        print(f"=== devices: {len(devices)} строк ===")
        for d in devices:
            print(f"  {d['signature'][:8]}  {d['name'] or 'Unknown':30} "
                  f"{d['vendor'] or 'Unknown':10}  пакетов={d['packet_count']:4} "
                  f"mac={d['unique_macs']}")

        macs = c.execute(
            "SELECT signature, mac, count FROM device_macs "
            "ORDER BY signature, first_seen"
        ).fetchall()

        print(f"\n=== device_macs: {len(macs)} строк ===")
        for m in macs:
            print(f"  {m['signature'][:8]}  {m['mac']}  count={m['count']}")

        # Ключевая проверка: есть ли дубликаты MAC между разными сигнатурами
        dupes = c.execute(
            "SELECT mac, COUNT(DISTINCT signature) AS sigs "
            "FROM device_macs GROUP BY mac HAVING sigs > 1"
        ).fetchall()

        print(f"\n=== MAC с несколькими сигнатурами (не слились) ===")
        if not dupes:
            print("  нет — merge работает корректно")
        else:
            for d in dupes:
                print(f"  {d['mac']}  сигнатур: {d['sigs']}")


if __name__ == "__main__":
    main()