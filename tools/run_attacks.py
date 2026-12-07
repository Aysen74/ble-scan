"""Запуск всех сценариев атак и сохранение в data/raw/attacks/."""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from collector import attacks, attacks_physical

OUTPUT_DIR = ROOT / "data" / "raw" / "attacks"
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)


def run_all():
    print("=== Сетевые атаки (attacks.py) ===\n")
    
    print("1. Fast interval (затопление)...")
    n = attacks.attack_fast_interval(
        str(OUTPUT_DIR / "attack_fast_interval.jsonl"),
        duration_sec=5,
        adv_interval=0.005
    )
    print(f"   Сгенерировано пакетов: {n}\n")
    
    print("2. Rotating MAC (фингерпринтинг)...")
    n = attacks.attack_rotating_mac(
        str(OUTPUT_DIR / "attack_rotating_mac.jsonl"),
        duration_sec=5,
        adv_interval=0.050,
        rotate_mac_period=0.5
    )
    print(f"   Сгенерировано пакетов: {n}\n")
    
    print("3. Static public (Privacy Downgrade)...")
    n = attacks.attack_static_public(
        str(OUTPUT_DIR / "attack_static_public.jsonl"),
        duration_sec=5,
        adv_interval=0.100
    )
    print(f"   Сгенерировано пакетов: {n}\n")
    
    print("=== Физические атаки (attacks_physical.py) ===\n")
    
    print("4. Legit two phase (контрольный)...")
    n = attacks_physical.scenario_legit_two_phase(
        str(OUTPUT_DIR / "scenario_legit_two_phase.jsonl"),
        n1=80, n2=80
    )
    print(f"   Сгенерировано пакетов: {n}\n")
    
    print("5. Clone RSSI shift...")
    n = attacks_physical.scenario_clone_rssi_shift(
        str(OUTPUT_DIR / "scenario_clone_rssi_shift.jsonl"),
        n1=80, n2=80
    )
    print(f"   Сгенерировано пакетов: {n}\n")
    
    print("6. Replay no jitter...")
    n = attacks_physical.scenario_replay_no_jitter(
        str(OUTPUT_DIR / "scenario_replay_no_jitter.jsonl"),
        n1=80, n2=80
    )
    print(f"   Сгенерировано пакетов: {n}\n")
    
    print("7. TX power spoof...")
    n = attacks_physical.scenario_tx_power_spoof(
        str(OUTPUT_DIR / "scenario_tx_power_spoof.jsonl"),
        n1=80, n2=80
    )
    print(f"   Сгенерировано пакетов: {n}\n")
    
    print("8. Clone combined...")
    n = attacks_physical.scenario_clone_combined(
        str(OUTPUT_DIR / "scenario_clone_combined.jsonl"),
        n1=80, n2=80
    )
    print(f"   Сгенерировано пакетов: {n}\n")
    
    print(f"Все файлы сохранены в {OUTPUT_DIR}")


if __name__ == "__main__":
    run_all()