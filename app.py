"""DMP Presence — учёт прихода и ухода сотрудников по офисному Wi-Fi.

Раз в минуту сервис сканирует локальную сеть (arp-scan). Телефон сотрудника в сети = сотрудник в офисе.
Приход = первое появление за день, уход = последнее появление. Телефоны иногда «засыпают» и пропадают
из сети на несколько минут, поэтому сотрудник считается в офисе, пока его не было видно меньше GRACE_MIN минут.
"""
import asyncio
import csv
import io
import os
import re
import secrets
import sqlite3
import subprocess
from contextlib import asynccontextmanager
from datetime import datetime, timedelta
from pathlib import Path
from zoneinfo import ZoneInfo

from fastapi import Depends, FastAPI, HTTPException
from fastapi.responses import HTMLResponse, Response
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from pydantic import BaseModel

BASE = Path(__file__).parent
DATA = Path(os.getenv("DATA_DIR", BASE / "data"))
DATA.mkdir(parents=True, exist_ok=True)
DB = DATA / "presence.db"

TZ = ZoneInfo(os.getenv("TZ", "Asia/Almaty"))
WORK_START = os.getenv("WORK_START", "09:00")
WORK_END = os.getenv("WORK_END", "18:00")
LATE_TOLERANCE_MIN = int(os.getenv("LATE_TOLERANCE_MIN", "10"))
GRACE_MIN = int(os.getenv("GRACE_MIN", "15"))
SCAN_INTERVAL = int(os.getenv("SCAN_INTERVAL", "60"))
SCAN_CMD = os.getenv("SCAN_CMD", "arp-scan --localnet --retry=3 --quiet --plain")
SCAN_IFACE = os.getenv("SCAN_IFACE", "")
ADMIN_USER = os.getenv("ADMIN_USER", "admin")
ADMIN_PASS = os.getenv("ADMIN_PASS", "")
WORKDAYS = {int(x) for x in os.getenv("WORKDAYS", "1,2,3,4,5").split(",")}  # 1=пн

MAC_RE = re.compile(r"([0-9a-f]{2}(?::[0-9a-f]{2}){5})", re.I)
STATE = {"last_scan": None, "last_count": 0, "last_error": ""}


# ---------- база ----------
def db():
    c = sqlite3.connect(DB)
    c.row_factory = sqlite3.Row
    return c


def init_db():
    with db() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS employees(
          id INTEGER PRIMARY KEY, name TEXT NOT NULL, position TEXT DEFAULT '',
          active INTEGER DEFAULT 1);
        CREATE TABLE IF NOT EXISTS devices(
          mac TEXT PRIMARY KEY, employee_id INTEGER, label TEXT DEFAULT '',
          ip TEXT DEFAULT '', vendor TEXT DEFAULT '', first_seen TEXT, last_seen TEXT);
        CREATE TABLE IF NOT EXISTS presence(
          mac TEXT, day TEXT, first_seen TEXT, last_seen TEXT, scans INTEGER DEFAULT 0,
          PRIMARY KEY(mac, day));
        CREATE INDEX IF NOT EXISTS presence_day ON presence(day);
        """)


def now() -> datetime:
    return datetime.now(TZ)


# ---------- сканер ----------
def parse_scan(text: str) -> list[dict]:
    """Понимает вывод arp-scan (--plain: ip<TAB>mac<TAB>vendor) и `ip neigh`."""
    found = {}
    for line in text.splitlines():
        m = MAC_RE.search(line)
        if not m:
            continue
        mac = m.group(1).lower()
        if mac in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff") or "FAILED" in line or "INCOMPLETE" in line:
            continue
        parts = line.split("\t")
        ipm = re.match(r"\s*(\d+\.\d+\.\d+\.\d+)", line)
        ip = ipm.group(1) if ipm else ""
        vendor = parts[2].strip() if len(parts) > 2 else ""
        found[mac] = {"mac": mac, "ip": ip, "vendor": vendor}
    return list(found.values())


def run_scan() -> list[dict]:
    cmd = SCAN_CMD + (f" --interface={SCAN_IFACE}" if SCAN_IFACE and "arp-scan" in SCAN_CMD else "")
    r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=50)
    if r.returncode != 0 and not r.stdout:
        raise RuntimeError((r.stderr or "scan failed").strip()[:300])
    return parse_scan(r.stdout)


def record(devs: list[dict], t: datetime | None = None):
    t = t or now()
    ts, day = t.isoformat(timespec="seconds"), t.date().isoformat()
    with db() as c:
        for d in devs:
            c.execute("""INSERT INTO devices(mac, ip, vendor, first_seen, last_seen) VALUES(?,?,?,?,?)
                         ON CONFLICT(mac) DO UPDATE SET ip=excluded.ip, last_seen=excluded.last_seen,
                         vendor=CASE WHEN excluded.vendor!='' THEN excluded.vendor ELSE devices.vendor END""",
                      (d["mac"], d["ip"], d["vendor"], ts, ts))
            c.execute("""INSERT INTO presence(mac, day, first_seen, last_seen, scans) VALUES(?,?,?,?,1)
                         ON CONFLICT(mac, day) DO UPDATE SET last_seen=excluded.last_seen,
                         scans=presence.scans+1""", (d["mac"], day, ts, ts))


async def scanner_loop():
    while True:
        try:
            devs = await asyncio.to_thread(run_scan)
            record(devs)
            STATE.update(last_scan=now().isoformat(timespec="seconds"), last_count=len(devs), last_error="")
        except Exception as e:
            STATE.update(last_error=str(e), last_scan=now().isoformat(timespec="seconds"))
        await asyncio.sleep(SCAN_INTERVAL)


@asynccontextmanager
async def lifespan(app):
    init_db()
    task = None
    if os.getenv("SCANNER", "on") != "off":
        task = asyncio.create_task(scanner_loop())
    yield
    if task:
        task.cancel()


app = FastAPI(title="DMP Presence", lifespan=lifespan)
security = HTTPBasic(auto_error=False)


def auth(cred: HTTPBasicCredentials | None = Depends(security)):
    if not ADMIN_PASS:
        return  # пароль не задан — доступ открыт (только для первой настройки)
    ok = cred is not None and secrets.compare_digest(cred.username, ADMIN_USER) and secrets.compare_digest(cred.password, ADMIN_PASS)
    if not ok:
        raise HTTPException(401, "Неверный логин или пароль", headers={"WWW-Authenticate": "Basic"})


# ---------- расчёты ----------
def hm(s: str) -> tuple[int, int]:
    h, m = s.split(":")
    return int(h), int(m)


def day_stats(day: str) -> list[dict]:
    """Для каждого активного сотрудника: приход, уход, часы, опоздание, в офисе сейчас."""
    with db() as c:
        emps = c.execute("SELECT * FROM employees WHERE active=1 ORDER BY name").fetchall()
        rows = c.execute("""SELECT d.employee_id, MIN(p.first_seen) a, MAX(p.last_seen) b, SUM(p.scans) n
                            FROM presence p JOIN devices d ON d.mac=p.mac
                            WHERE p.day=? AND d.employee_id IS NOT NULL GROUP BY d.employee_id""",
                         (day,)).fetchall()
    by = {r["employee_id"]: r for r in rows}
    sh, sm = hm(WORK_START)
    out, n = [], now()
    for e in emps:
        r = by.get(e["id"])
        item = {"id": e["id"], "name": e["name"], "position": e["position"],
                "arrival": None, "departure": None, "hours": 0, "late_min": 0, "in_office": False}
        if r:
            a = datetime.fromisoformat(r["a"])
            b = datetime.fromisoformat(r["b"])
            start = a.replace(hour=sh, minute=sm, second=0)
            late = int((a - start).total_seconds() // 60)
            item.update(arrival=a.strftime("%H:%M"), departure=b.strftime("%H:%M"),
                        hours=round((b - a).total_seconds() / 3600, 2),
                        late_min=late if late > LATE_TOLERANCE_MIN else 0,
                        in_office=(day == n.date().isoformat() and n - b < timedelta(minutes=GRACE_MIN)))
            if item["in_office"]:
                item["departure"] = None
        out.append(item)
    return out


def month_report(month: str) -> list[dict]:
    y, m = map(int, month.split("-"))
    d = datetime(y, m, 1)
    with db() as c:
        first = c.execute("SELECT MIN(day) FROM presence").fetchone()[0] or now().date().isoformat()
    days = []
    while d.month == m and d.date() <= now().date():
        if d.isoweekday() in WORKDAYS and d.date().isoformat() >= first:  # дни до запуска не считаем
            days.append(d.date().isoformat())
        d += timedelta(days=1)
    agg = {}
    for day in days:
        for s in day_stats(day):
            a = agg.setdefault(s["id"], {"name": s["name"], "position": s["position"], "present": 0,
                                         "absent": 0, "lates": 0, "late_min": 0, "hours": 0.0,
                                         "arrivals": [], "days": {}})
            if s["arrival"]:
                a["present"] += 1
                a["hours"] += s["hours"]
                a["arrivals"].append(s["arrival"])
                if s["late_min"]:
                    a["lates"] += 1
                    a["late_min"] += s["late_min"]
            else:
                a["absent"] += 1
            a["days"][day] = {"a": s["arrival"], "b": s["departure"], "late": s["late_min"]}
    res = []
    for a in agg.values():
        mins = [int(x[:2]) * 60 + int(x[3:]) for x in a.pop("arrivals")]
        a["avg_arrival"] = f"{sum(mins)//len(mins)//60:02d}:{sum(mins)//len(mins)%60:02d}" if mins else "—"
        a["hours"] = round(a["hours"], 1)
        res.append(a)
    return sorted(res, key=lambda x: x["name"])


# ---------- API ----------
class Employee(BaseModel):
    name: str
    position: str = ""
    active: bool = True


class DeviceAssign(BaseModel):
    employee_id: int | None = None
    label: str = ""


@app.get("/", response_class=HTMLResponse)
def index(_=Depends(auth)):
    return (BASE / "index.html").read_text("utf-8")


@app.get("/api/status")
def status(_=Depends(auth)):
    return {**STATE, "work_start": WORK_START, "work_end": WORK_END, "grace_min": GRACE_MIN,
            "late_tolerance_min": LATE_TOLERANCE_MIN, "now": now().isoformat(timespec="seconds")}


@app.get("/api/today")
def today(day: str | None = None, _=Depends(auth)):
    return day_stats(day or now().date().isoformat())


@app.get("/api/report")
def report(month: str | None = None, _=Depends(auth)):
    return month_report(month or now().strftime("%Y-%m"))


@app.get("/api/report.csv")
def report_csv(month: str | None = None, _=Depends(auth)):
    month = month or now().strftime("%Y-%m")
    rep = month_report(month)
    days = sorted({d for r in rep for d in r["days"]})
    buf = io.StringIO()
    w = csv.writer(buf, delimiter=";")
    w.writerow(["Сотрудник", "Должность", "Дней в офисе", "Пропусков", "Опозданий", "Минут опозданий",
                "Часов", "Средний приход"] + days)
    for r in rep:
        w.writerow([r["name"], r["position"], r["present"], r["absent"], r["lates"], r["late_min"],
                    r["hours"], r["avg_arrival"]] +
                   [f"{v['a']}-{v['b'] or ''}" if v["a"] else "—" for v in (r["days"][d] for d in days)])
    return Response("﻿" + buf.getvalue(), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="presence_{month}.csv"'})


@app.get("/api/employees")
def employees(_=Depends(auth)):
    with db() as c:
        emps = [dict(r) for r in c.execute("SELECT * FROM employees ORDER BY active DESC, name")]
        devs = [dict(r) for r in c.execute("SELECT * FROM devices WHERE employee_id IS NOT NULL")]
    for e in emps:
        e["devices"] = [d for d in devs if d["employee_id"] == e["id"]]
    return emps


@app.post("/api/employees")
def add_employee(e: Employee, _=Depends(auth)):
    with db() as c:
        cur = c.execute("INSERT INTO employees(name, position, active) VALUES(?,?,?)",
                        (e.name.strip(), e.position.strip(), int(e.active)))
    return {"id": cur.lastrowid}


@app.put("/api/employees/{eid}")
def edit_employee(eid: int, e: Employee, _=Depends(auth)):
    with db() as c:
        c.execute("UPDATE employees SET name=?, position=?, active=? WHERE id=?",
                  (e.name.strip(), e.position.strip(), int(e.active), eid))
    return {"ok": True}


@app.get("/api/devices")
def devices(hours: int = 24, _=Depends(auth)):
    since = (now() - timedelta(hours=hours)).isoformat(timespec="seconds")
    with db() as c:
        rows = c.execute("""SELECT d.*, e.name employee FROM devices d LEFT JOIN employees e ON e.id=d.employee_id
                            WHERE d.last_seen>=? ORDER BY d.employee_id IS NOT NULL, d.last_seen DESC""",
                         (since,)).fetchall()
    n = now()
    out = []
    for r in rows:
        x = dict(r)
        x["online"] = n - datetime.fromisoformat(r["last_seen"]) < timedelta(minutes=GRACE_MIN)
        x["randomized"] = int(r["mac"][1], 16) & 2 == 2  # «частный» MAC телефона
        out.append(x)
    return out


@app.put("/api/devices/{mac}")
def assign_device(mac: str, a: DeviceAssign, _=Depends(auth)):
    with db() as c:
        c.execute("UPDATE devices SET employee_id=?, label=? WHERE mac=?", (a.employee_id, a.label, mac.lower()))
    return {"ok": True}
