"""Веб-интерфейс BLE Privacy Monitor."""

import asyncio
import json
import sys
import threading
import time
from datetime import datetime
from pathlib import Path

from flask import Flask, render_template, request, redirect, url_for, flash

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from bleak import BleakScanner
from storage import db, persist
from profiles.device_profile import DeviceProfiler, merge_profiles_by_mac
from engine.pipeline import evaluate
from analyzers.network import NetworkAnalyzer
from analyzers.physical import PhysicalAnalyzer

app = Flask(__name__)
app.secret_key = 'ble-privacy-monitor-secret-key'

# Инициализация БД при старте
db.init_db()

# ------------------------------------------------------------------
# Состояние сканирования (глобальное, разделяется между потоками)
# ------------------------------------------------------------------
scan_state = {
    "is_scanning": False,
    "thread": None,
    "profiler": None,
    "start_time": None,
    "packets": 0,
}

# ------------------------------------------------------------------
# Фильтр Jinja2 для форматирования времени
# ------------------------------------------------------------------
@app.template_filter('timestamp')
def timestamp_filter(value):
    """Форматирование Unix timestamp в читаемое время."""
    if value is None:
        return 'N/A'
    return datetime.fromtimestamp(float(value)).strftime('%Y-%m-%d %H:%M:%S')


# ------------------------------------------------------------------
# Фоновый поток сканирования
# ------------------------------------------------------------------
def _scan_worker():
    """Цикл сбора BLE-пакетов в фоновом потоке."""
    output_path = ROOT / "data" / "raw" / "web_capture.jsonl"
    output_path.parent.mkdir(parents=True, exist_ok=True)

    # Очищаем файл перед новым сбором
    if output_path.exists():
        output_path.unlink()

    profiler = DeviceProfiler(window=256)
    scan_state["profiler"] = profiler
    scan_state["packets"] = 0

    def collector_callback(device, adv):
        if not scan_state["is_scanning"]:
            return
        record = {
            "timestamp_unix": time.time(),
            "address": device.address,
            "rssi_dbm": adv.rssi,
            "decoded": {
                "local_name": adv.local_name,
                "manufacturer_data": {
                    hex(k): v.hex() for k, v in adv.manufacturer_data.items()
                },
            },
        }
        with open(output_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")

        try:
            profiler.process_record(record)
        except ValueError:
            return

        scan_state["packets"] += 1

        # Каждые 25 пакетов — объединяем профили и сохраняем в БД
        if scan_state["packets"] % 25 == 0:
            merge_profiles_by_mac(profiler)
            profiles = list(profiler.profiles.values())
            persist.save_profiles(profiles)

    async def scan():
        scanner = BleakScanner(detection_callback=collector_callback)
        await scanner.start()
        while scan_state["is_scanning"]:
            await asyncio.sleep(1)
        await scanner.stop()

        # Финальное сохранение после остановки
        merge_profiles_by_mac(profiler)
        profiles = list(profiler.profiles.values())
        persist.save_profiles(profiles)
        decisions = evaluate(profiles)
        persist.save_decisions(decisions)

    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    loop.run_until_complete(scan())


# ------------------------------------------------------------------
# Роуты
# ------------------------------------------------------------------
@app.route('/')
def index():
    """Главная страница — список устройств."""
    capture_path = ROOT / "data" / "raw" / "web_capture.jsonl"
    if not capture_path.exists():
        return render_template('devices.html', devices=[], scan_state=scan_state)

    # Строим профили
    profiler = DeviceProfiler(window=256)
    with open(capture_path, 'r', encoding='utf-8') as f:
        for line in f:
            if line.strip():
                record = json.loads(line)
                try:
                    profiler.process_record(record)
                except ValueError:
                    continue

    # Объединяем по MAC
    merge_profiles_by_mac(profiler)

    # Формируем список для шаблона
    devices = []
    for profile in sorted(profiler.profiles.values(), key=lambda p: p.packet_count, reverse=True):
        snap = profile.stable_snapshot or {}
        rssi_stats = profile.rssi_stats()
        mac = profile.mac_history[0]["mac"] if profile.mac_history else "N/A"
        vendor = get_vendor_name(snap)

        devices.append({
            "signature": profile.signature,
            "name": snap.get("local_name") or vendor,
            "mac": mac,
            "vendor": vendor,
            "packet_count": profile.packet_count,
            "rssi_mean": rssi_stats.get("mean", 0) if rssi_stats else 0,
        })

    return render_template('devices.html', devices=devices, scan_state=scan_state)


@app.route('/start_scan', methods=['POST'])
def start_scan():
    """Запуск сканирования BLE."""
    if scan_state["is_scanning"]:
        flash('Сканирование уже запущено', 'warning')
        return redirect(url_for('index'))

    scan_state["is_scanning"] = True
    scan_state["start_time"] = time.time()
    scan_state["thread"] = threading.Thread(target=_scan_worker, daemon=True)
    scan_state["thread"].start()

    flash('Сканирование запущено', 'success')
    return redirect(url_for('index'))


@app.route('/stop_scan', methods=['POST'])
def stop_scan():
    """Остановка сканирования BLE."""
    if not scan_state["is_scanning"]:
        flash('Сканирование не запущено', 'warning')
        return redirect(url_for('index'))

    scan_state["is_scanning"] = False
    # Ждём завершения потока (не более 10 секунд)
    if scan_state["thread"] and scan_state["thread"].is_alive():
        scan_state["thread"].join(timeout=10)

    flash('Сканирование остановлено', 'success')
    return redirect(url_for('index'))


@app.route('/device/<signature>')
def device_detail(signature):
    """Детальная информация об устройстве."""
    with db.connect() as conn:
        device = conn.execute(
            "SELECT * FROM devices WHERE signature=?", (signature,)
        ).fetchone()
        history = db.history(conn, signature)
        macs = db.get_macs_for_device(conn, signature)

    if not device:
        flash('Устройство не найдено', 'error')
        return redirect(url_for('index'))

    device = dict(device)
    device["macs"] = macs
    return render_template('device.html', device=device, history=history)


@app.route('/alerts')
def alerts():
    """Журнал алертов."""
    status = request.args.get('status')
    with db.connect() as conn:
        alerts_list = db.list_alerts(conn, status=status)
    return render_template('alerts.html', alerts=alerts_list, current_status=status)


@app.route('/alert/<int:alert_id>/status', methods=['POST'])
def update_alert_status(alert_id):
    """Изменение статуса алерта."""
    new_status = request.form.get('status')
    if new_status in ('new', 'acknowledged', 'resolved', 'false_positive'):
        with db.connect() as conn:
            db.set_status(conn, alert_id, new_status)
        flash(f'Статус обновлён: {new_status}', 'success')
    return redirect(url_for('alerts'))


@app.route('/analysis', methods=['GET', 'POST'])
def analysis():
    """Анализ JSONL-файла."""
    results = None
    if request.method == 'POST':
        file_path = request.form.get('file_path', '')
        if file_path:
            path = Path(file_path)
            if not path.is_absolute():
                path = ROOT / path

            if path.exists():
                records = []
                with open(path, 'r', encoding='utf-8') as f:
                    for line in f:
                        if line.strip():
                            records.append(json.loads(line))

                profiler = DeviceProfiler(window=256)
                for r in records:
                    profiler.process_record(r)
                profiler.merge_by_mac()
                profiles = list(profiler.profiles.values())

                decisions = evaluate(profiles)
                results = {
                    'file': path.name,
                    'records': len(records),
                    'profiles': len(profiles),
                    'decisions': [d for d in decisions if d['level'] != 'none']
                }
            else:
                flash('Файл не найден', 'error')

    return render_template('analysis.html', results=results)


# ------------------------------------------------------------------
# Вспомогательные функции (vendor detection)
# ------------------------------------------------------------------
def normalize_company_id(cid: str) -> str:
    cid = str(cid).upper()
    if cid.startswith("0X"):
        cid = cid[2:]
    return f"0x{cid.zfill(4)}"


VENDOR_NAMES = {
    "0x004C": "Apple",
    "0x0075": "Samsung",
    "0x0006": "Microsoft",
    "0x0D23": "Gree",
    "0x07D0": "Tuya",
    "0x00E0": "Google",
}


def get_vendor_name(decoded: dict) -> str:
    mfg = decoded.get("manufacturer_data", {})
    for cid in mfg:
        cid_norm = normalize_company_id(cid)
        if cid_norm in VENDOR_NAMES:
            return VENDOR_NAMES[cid_norm]
    return "Unknown"


if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)