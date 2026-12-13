"""
demo-web - Ứng dụng web nội bộ "MiniShop" CÓ LỖ HỔNG CHỦ ĐÍCH cho lab Mini-SOC (chỉ chạy trong mạng lab 10.0.0.0/24).

Lỗ hổng cố ý (mỗi lỗ hổng là 1 kịch bản tấn công trong bộ ground truth):
  /login     POST  SQL Injection (vượt qua xác thực)            MITRE T1190
             POST  Đăng nhập sai nhiều lần (brute-force web)      MITRE T1110
  /search    GET   Reflected XSS (tham số q không được escape)    MITRE T1059.007
  /upload    POST  Tải lên file không kiểm tra phần mở rộng       MITRE T1505.003
  /ping      GET   Command Injection (host đưa thẳng vào shell)   MITRE T1059.004
  /download  GET   Path Traversal (file ghép thẳng vào đường dẫn) MITRE T1083

Ghi log (đây là phần sửa vấn đề C - "mù tầng web"):
  /var/log/demo-web/access.log  định dạng Apache "combined"  -> Wazuh (log_format apache, rule 31xxx có sẵn)
  /var/log/demo-web/app.log     JSON mỗi dòng 1 sự kiện      -> Wazuh (log_format json, rule 1003xx tự viết)
  Cả 2 file được rsyslog (imfile) đẩy về SOC Core: /var/log/remote/10.0.0.10/demo-web*/<ngày>.log
  -> AI Agent đọc được bằng query_rsyslog(service="demo-web").

Log ứng dụng ghi KẾT QUẢ của mỗi thao tác (đăng nhập thành công/thất bại, lỗi SQL, file đã lưu, lệnh đã chạy...)
-> Agent phân biệt được tấn công Thành công / Thất bại thay vì chỉ "Đang thăm dò".
"""
import json
import os
import sqlite3
import subprocess
import time
from datetime import datetime, timezone

from flask import Flask, g, redirect, render_template_string, request, send_from_directory, session

BASE = os.path.dirname(os.path.abspath(__file__))
DB = os.getenv("DEMO_WEB_DB", os.path.join(BASE, "app.db"))
LOG_DIR = os.getenv("DEMO_WEB_LOG_DIR", "/var/log/demo-web")
UPLOAD_DIR = os.getenv("DEMO_WEB_UPLOAD_DIR", os.path.join(BASE, "uploads"))
FILES_DIR = os.path.join(BASE, "files")

app = Flask(__name__)
app.secret_key = os.getenv("DEMO_WEB_SECRET", "lab-only-secret")
app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024
os.makedirs(UPLOAD_DIR, exist_ok=True)


# ----------------------------------------------------------------------------- log
def _write(name, line):
    try:
        with open(os.path.join(LOG_DIR, name), "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except OSError as e:  # không để lỗi ghi log làm sập ứng dụng
        app.logger.error("Không ghi được log %s: %s", name, e)


def app_log(event, **fields):
    """1 dòng JSON / sự kiện. Khóa 'srcip' trùng tên trường chuẩn của Wazuh -> Wazuh tự nhận là IP nguồn."""
    rec = {"app": "demo-web", "ts": datetime.now(timezone.utc).astimezone().isoformat(timespec="milliseconds"),
           "event": event, "srcip": request.remote_addr, "method": request.method, "path": request.path}
    rec.update({k: (v if isinstance(v, (int, float, bool)) or v is None else str(v)[:500]) for k, v in fields.items()})
    _write("app.log", json.dumps(rec, ensure_ascii=False))


@app.before_request
def _start_timer():
    g.t0 = time.time()


@app.after_request
def access_log(resp):
    """Apache combined: IP - user [thời gian] "request line" status bytes "referer" "user-agent"."""
    uri = request.environ.get("RAW_URI") or request.environ.get("REQUEST_URI") or request.full_path.rstrip("?")
    line = '{ip} - {user} [{ts}] "{method} {uri} {proto}" {status} {size} "{ref}" "{ua}"'.format(
        ip=request.remote_addr, user=session.get("user") or "-",
        ts=datetime.now().astimezone().strftime("%d/%b/%Y:%H:%M:%S %z"),
        method=request.method, uri=uri, proto=request.environ.get("SERVER_PROTOCOL", "HTTP/1.1"),
        status=resp.status_code, size=resp.calculate_content_length() or "-",
        ref=(request.referrer or "-").replace('"', "%22"), ua=(request.user_agent.string or "-").replace('"', "%22"))
    _write("access.log", line)
    return resp


# ----------------------------------------------------------------------------- giao diện
PAGE = """<!doctype html><html lang="vi"><head><meta charset="utf-8"><title>MiniShop nội bộ</title>
<style>body{font-family:sans-serif;max-width:860px;margin:30px auto;padding:0 16px}nav a{margin-right:14px}
.box{border:1px solid #ccc;border-radius:8px;padding:14px;margin:14px 0}pre{background:#f4f4f4;padding:10px;overflow:auto}</style></head>
<body><h2>MiniShop · Hệ thống nội bộ</h2>
<nav><a href="/">Trang chủ</a><a href="/search">Tìm sản phẩm</a><a href="/upload">Tải tài liệu</a>
<a href="/ping">Kiểm tra kết nối</a><a href="/download?file=huong_dan.txt">Tài liệu</a>
{% if user %}<a href="/admin">Quản trị</a><a href="/logout">Đăng xuất ({{ user }})</a>{% else %}<a href="/login">Đăng nhập</a>{% endif %}</nav>
<div class="box">{{ body|safe }}</div><p style="color:#888">Ứng dụng có lỗ hổng chủ đích - chỉ dùng trong lab Mini-SOC.</p></body></html>"""


def page(body, status=200):
    return render_template_string(PAGE, body=body, user=session.get("user")), status


def esc(s):
    return str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


def db():
    conn = sqlite3.connect(DB)
    conn.row_factory = sqlite3.Row
    return conn


@app.route("/")
def index():
    return page("<p>Chào mừng tới cổng thông tin nội bộ MiniShop.</p>")


@app.route("/healthz")
def healthz():
    return "ok"


# ---- 1. SQL Injection + brute-force trên form đăng nhập
LOGIN_FORM = """<h3>Đăng nhập</h3><form method="post" action="/login">
<p>Tên đăng nhập<br><input name="username"></p><p>Mật khẩu<br><input name="password" type="password"></p>
<button>Đăng nhập</button></form>"""


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return page(LOGIN_FORM)
    username = request.form.get("username", "")
    password = request.form.get("password", "")
    # CỐ Ý CÓ LỖ HỔNG: ghép chuỗi trực tiếp vào câu SQL
    query = f"SELECT username, role FROM users WHERE username = '{username}' AND password = '{password}'"
    conn = db()
    try:
        row = conn.execute(query).fetchone()
    except sqlite3.Error as e:
        app_log("SQL_ERROR", input_user=username, error=e)
        return page(f"<p>Lỗi hệ thống: {esc(e)}</p>", 500)
    finally:
        conn.close()
    if row:
        session["user"], session["role"] = row["username"], row["role"]
        # input_user là chuỗi người dùng gõ; user là tài khoản thực tế được cấp phiên.
        # Hai giá trị khác nhau (vd input "admin' --" -> user "admin") là dấu hiệu SQLi vượt xác thực THÀNH CÔNG.
        app_log("LOGIN_SUCCESS", input_user=username, user=row["username"], role=row["role"],
                input_matches_user=(username == row["username"]))
        return redirect("/admin")
    app_log("LOGIN_FAILED", input_user=username)
    return page("<p>Sai tên đăng nhập hoặc mật khẩu.</p>" + LOGIN_FORM, 401)


@app.route("/logout")
def logout():
    if session.get("user"):
        app_log("LOGOUT", user=session["user"])
    session.clear()
    return redirect("/")


@app.route("/admin")
def admin():
    if not session.get("user"):
        app_log("ACCESS_DENIED", resource="/admin")
        return page("<p>Cần đăng nhập.</p>", 403)
    conn = db()
    users = conn.execute("SELECT username, role FROM users").fetchall()
    conn.close()
    app_log("ADMIN_VIEW", user=session["user"], role=session.get("role"))
    rows = "".join(f"<li>{esc(u['username'])} ({esc(u['role'])})</li>" for u in users)
    return page(f"<h3>Trang quản trị</h3><p>Xin chào {esc(session['user'])}.</p><p>Danh sách tài khoản:</p><ul>{rows}</ul>")


# ---- 2. Reflected XSS
@app.route("/search")
def search():
    q = request.args.get("q", "")
    conn = db()
    items = conn.execute("SELECT name, price FROM products WHERE name LIKE ?", (f"%{q}%",)).fetchall()
    conn.close()
    if q:
        app_log("SEARCH", query=q, results=len(items))
    rows = "".join(f"<li>{esc(i['name'])} - {i['price']:,} đ</li>" for i in items)
    # CỐ Ý CÓ LỖ HỔNG: in lại q không escape
    return page(f"""<h3>Tìm sản phẩm</h3><form><input name="q" value=""><button>Tìm</button></form>
        <p>Kết quả cho: {q}</p><ul>{rows or '<li>Không có</li>'}</ul>""")


# ---- 3. Tải lên file không kiểm tra
@app.route("/upload", methods=["GET", "POST"])
def upload():
    form = """<h3>Tải tài liệu</h3><form method="post" enctype="multipart/form-data">
      <input type="file" name="file"> <button>Tải lên</button></form>"""
    if request.method == "GET":
        return page(form)
    f = request.files.get("file")
    if not f or not f.filename:
        app_log("UPLOAD_FAILED", reason="no file")
        return page("<p>Chưa chọn file.</p>" + form, 400)
    # CỐ Ý CÓ LỖ HỔNG: không kiểm tra phần mở rộng / nội dung (chỉ bỏ thư mục để file luôn nằm trong uploads/)
    name = os.path.basename(f.filename.replace("\\", "/"))
    path = os.path.join(UPLOAD_DIR, name)
    f.save(path)
    app_log("UPLOAD_SAVED", filename=name, size=os.path.getsize(path), user=session.get("user"))
    return page(f'<p>Đã lưu: <a href="/uploads/{esc(name)}">{esc(name)}</a></p>' + form)


@app.route("/uploads/<path:name>")
def uploaded(name):
    app_log("UPLOAD_ACCESS", filename=name)
    return send_from_directory(UPLOAD_DIR, name)


# ---- 4. Command Injection
@app.route("/ping")
def ping():
    host = request.args.get("host", "")
    form = '<h3>Kiểm tra kết nối</h3><form><input name="host" placeholder="10.0.0.1"><button>Ping</button></form>'
    if not host:
        return page(form)
    # CỐ Ý CÓ LỖ HỔNG: đưa thẳng tham số vào shell
    try:
        r = subprocess.run(f"ping -c 1 -W 1 {host}", shell=True, capture_output=True, text=True, timeout=8)
        out, code = (r.stdout + r.stderr)[-3000:], r.returncode
    except subprocess.TimeoutExpired:
        out, code = "Hết thời gian chờ", -1
    app_log("PING", host=host, exit_code=code, output_bytes=len(out))
    return page(form + f"<pre>{esc(out)}</pre>")


# ---- 5. Path Traversal
@app.route("/download")
def download():
    name = request.args.get("file", "")
    # CỐ Ý CÓ LỖ HỔNG: ghép thẳng tên file vào đường dẫn, không chặn "../"
    path = os.path.join(FILES_DIR, name)
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            data = f.read(20000)
    except OSError as e:
        app_log("FILE_READ_FAILED", file=name, error=type(e).__name__)
        return page(f"<p>Không mở được tài liệu {esc(name)}.</p>", 404)
    app_log("FILE_READ", file=name, resolved=os.path.realpath(path), bytes=len(data))
    return page(f"<h3>{esc(name)}</h3><pre>{esc(data)}</pre>")


if __name__ == "__main__":  # chạy thử nhanh; trên Victim chạy bằng gunicorn (demo-web.service)
    app.run(host="0.0.0.0", port=8080)
