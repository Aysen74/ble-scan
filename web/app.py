"""Веб-интерфейс BLE Privacy Monitor."""

import json
import sys
from pathlib import Path

from flask import Flask, render_template, request, redirect, url_for, flash

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from storage import db
from profiles.device_profile import DeviceProfiler, merge_profiles_by_mac
from engine.pipeline import evaluate
from analyzers.network import NetworkAnalyzer
from analyzers.physical import PhysicalAnalyzer

app = Flask(__name__)
app.secret_key = 'ble-privacy-monitor-secret-key'

# Инициализация БД при старте
db.init_db()
from datetime import datetime

@app.template_filter('timestamp')
def timestamp_filter(value):
    """Форматирование Unix timestamp в читаемое время."""
    if value is None:
        return 'N/A'
    return datetime.fromtimestamp(float(value)).strftime('%Y-%m-%d %H:%M:%S')

@app.route('/')
def index():
    """Главная страница — список устройств."""
    with db.connect() as conn:
        devices = db.list_devices(conn)
        # Обогащаем каждое устройство списком MAC-адресов
        for d in devices:
            d["macs"] = db.get_macs_for_device(conn, d["signature"])
    return render_template('devices.html', devices=devices)


@app.route('/device/<signature>')
def device_detail(signature):
    with db.connect() as conn:
        device = conn.execute(
            "SELECT * FROM devices WHERE signature=?", (signature,)
        ).fetchone()
        history = db.history(conn, signature)
        macs = conn.execute(
            "SELECT mac FROM device_macs WHERE signature=? ORDER BY last_seen DESC",
            (signature,)).fetchall()
    if not device:
        flash('Устройство не найдено', 'error')
        return redirect(url_for('index'))
    device = dict(device)
    device["macs"] = [m["mac"] for m in macs]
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


@app.route('/collect', methods=['POST'])
def start_collection():
    """Запуск сбора эфира (заглушка — реальный сбор через main.py)."""
    flash('Сбор запускается через main.py --real', 'info')
    return redirect(url_for('index'))



if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)