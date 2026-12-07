"""Веб-интерфейс BLE Privacy Monitor."""

import asyncio
import json
import sys
import threading
import time
from datetime import datetime
from pathlib import Path
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, flash, send_file, session
from flask_wtf.csrf import CSRFProtect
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
app.secret_key = 'ble-privacy-monitor-secret-key-change-in-production'
csrf = CSRFProtect(app)
# Инициализация БД при старте
db.init_db()
def _ensure_default_user():
    with db.connect() as c:
        users = c.execute("SELECT COUNT(*) as cnt FROM users").fetchone()
        if users["cnt"] == 0:
            db.create_user(c, "admin", "admin123")
            print("Создан пользователь по умолчанию: admin / admin123")

_ensure_default_user()
def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            flash('Требуется авторизация', 'warning')
            return redirect(url_for('login', next=request.url))
        return f(*args, **kwargs)
    return decorated_function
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
# Аутентификация
# ------------------------------------------------------------------
@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        
        with db.connect() as c:
            user = db.verify_user(c, username, password)
        
        if user:
            session['user_id'] = user['id']
            session['username'] = user['username']
            flash(f'Добро пожаловать, {user["username"]}!', 'success')
            next_page = request.args.get('next', url_for('index'))
            return redirect(next_page)
        else:
            flash('Неверный логин или пароль', 'error')
    
    return render_template('login.html')

@app.route('/logout')
@login_required
def logout():
    session.clear()
    flash('Вы вышли из системы', 'info')
    return redirect(url_for('login'))

# ------------------------------------------------------------------
# Фоновый поток сканирования
# ------------------------------------------------------------------
def _scan_worker():
    """Цикл сбора BLE-пакетов в фоновом потоке."""
    # Генерируем уникальное имя файла с timestamp
    timestamp = int(time.time())
    scan_dir = ROOT / "data" / "raw" / "scans"
    scan_dir.mkdir(parents=True, exist_ok=True)
    
    output_path = scan_dir / f"scan_{timestamp}.jsonl"
    
    profiler = DeviceProfiler(window=256)
    scan_state["profiler"] = profiler
    scan_state["packets"] = 0
    scan_state["output_path"] = output_path

    # Создаём запись о сканировании в БД
    with db.connect() as c:
        session_id = db.create_scan_session(
            c,
            file_path=str(output_path),
            file_name=f"scan_{timestamp}.jsonl",
            packet_count=0,
            note="Автоматическое сканирование"
        )
    scan_state["session_id"] = session_id

    def collector_callback(device, adv):
        if not scan_state["is_scanning"]:
            return
        record = {
            "timestamp_unix": time.time(),
            "address": device.address,
            "rssi_dbm": adv.rssi,
            "decoded": {
                "local_name": adv.local_name,
                "tx_power_dbm": adv.tx_power,
                "service_uuids": list(adv.service_uuids),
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
        
        # Очищаем старые данные перед записью новых
        with db.connect() as c:
            c.execute("DELETE FROM observations")
            c.execute("DELETE FROM device_macs")
            c.execute("DELETE FROM devices")
        
        persist.save_profiles(profiles)
        decisions = evaluate(profiles)
        persist.save_decisions(decisions)

        # Обновляем запись о сканировании
        with db.connect() as c:
            db.update_scan_session(c, scan_state["session_id"], 
                                   ended_at=time.time(), 
                                   packet_count=scan_state["packets"])

    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    loop.run_until_complete(scan())
# ------------------------------------------------------------------
# Роуты
# ------------------------------------------------------------------
@app.route('/')
@login_required
def index():
    """Главная страница — список устройств из БД."""
    with db.connect() as conn:
        devices = db.list_devices(conn)
        for d in devices:
            d["macs"] = db.get_macs_for_device(conn, d["signature"])
    
    device_list = []
    for d in devices:
        device_list.append({
            "signature": d["signature"],
            "name": d["name"] or "Unknown",
            "mac": d["macs"][0] if d["macs"] else "N/A",
            "vendor": d["vendor"] or "Unknown",
            "packet_count": d["packet_count"],
            "rssi_mean": d["rssi_mean"] or 0,
        })
    
    return render_template('devices.html', devices=device_list, scan_state=scan_state)


@app.route('/start_scan', methods=['POST'])
@login_required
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
@login_required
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

@app.route('/download_capture')
@login_required
def download_capture():
    """Скачивание файла с сырыми данными сканирования."""
    capture_path = ROOT / "data" / "raw" / "web_capture.jsonl"
    if not capture_path.exists():
        flash('Файл сканирования не найден. Запустите сканирование.', 'warning')
        return redirect(url_for('index'))
    
    return send_file(
        capture_path,
        as_attachment=True,
        download_name='ble_capture.jsonl',
        mimetype='application/json'
    )
@app.route('/device/<signature>')
@login_required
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
    
    # Парсим snapshot_json
    if device.get("snapshot_json"):
        device["snapshot"] = json.loads(device["snapshot_json"])
    else:
        device["snapshot"] = {}

    return render_template('device.html', device=device, history=history)

@app.route('/cleanup_scans', methods=['POST'])
@login_required
def cleanup_scans():
    """Очистка старых сканирований."""
    days = int(request.form.get('days', 30))
    with db.connect() as conn:
        deleted = db.cleanup_old_scans(conn, days)
    flash(f'Удалено {deleted} старых сканирований', 'success')
    return redirect(url_for('scan_history'))
@app.route('/alerts')
@login_required
def alerts():
    """Журнал алертов."""
    status = request.args.get('status')
    with db.connect() as conn:
        alerts_list = db.list_alerts(conn, status=status)
    return render_template('alerts.html', alerts=alerts_list, current_status=status)


@app.route('/alert/<int:alert_id>/status', methods=['POST'])
@login_required
def update_alert_status(alert_id):
    """Изменение статуса алерта."""
    new_status = request.form.get('status')
    if new_status in ('new', 'acknowledged', 'resolved', 'false_positive'):
        with db.connect() as conn:
            db.set_status(conn, alert_id, new_status)
        flash(f'Статус обновлён: {new_status}', 'success')
    return redirect(url_for('alerts'))


@app.route('/analysis', methods=['GET', 'POST'])
@login_required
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
                merge_profiles_by_mac(profiler)
                profiles = list(profiler.profiles.values())

                decisions = evaluate(profiles)
                persist.save_decisions(decisions)
                results = {
                    'file': path.name,
                    'records': len(records),
                    'profiles': len(profiles),
                    'decisions': [d for d in decisions if d['level'] != 'none']
                }
            else:
                flash('Файл не найден', 'error')

    return render_template('analysis.html', results=results)

@app.route('/scan_history')
@login_required
def scan_history():
    """История сканирований."""
    with db.connect() as conn:
        sessions = db.list_scan_sessions(conn, limit=100)
        # Проверяем, существуют ли файлы на диске
        for s in sessions:
            file_path = Path(s['file_path'])
            s['file_exists'] = file_path.exists()
            if s['file_exists']:
                s['file_size_kb'] = file_path.stat().st_size / 1024
            else:
                s['file_size_kb'] = 0
    return render_template('scan_history.html', sessions=sessions)


@app.route('/download_scan/<int:session_id>')
@login_required
def download_scan(session_id):
    """Скачивание файла сканирования по id."""
    with db.connect() as conn:
        session = db.get_scan_session(conn, session_id)

    if not session:
        flash('Сканирование не найдено', 'error')
        return redirect(url_for('scan_history'))

    file_path = Path(session['file_path'])
    if not file_path.exists():
        flash('Файл сканирования не найден на диске', 'error')
        return redirect(url_for('scan_history'))

    return send_file(
        file_path,
        as_attachment=True,
        download_name=session['file_name'],
        mimetype='application/json'
    )


@app.route('/delete_scan/<int:session_id>', methods=['POST'])
@login_required
def delete_scan(session_id):
    """Удаление сканирования (запись + файл)."""
    with db.connect() as conn:
        session = db.get_scan_session(conn, session_id)
        if not session:
            flash('Сканирование не найдено', 'error')
            return redirect(url_for('scan_history'))

        # Удаляем файл с диска
        file_path = Path(session['file_path'])
        if file_path.exists():
            try:
                file_path.unlink()
            except OSError as e:
                flash(f'Не удалось удалить файл: {e}', 'error')
                return redirect(url_for('scan_history'))

        # Удаляем запись из БД
        db.delete_scan_session(conn, session_id)

    flash('Сканирование удалено', 'success')
    return redirect(url_for('scan_history'))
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