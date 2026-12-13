"""Tạo lại CSDL mẫu cho demo-web (xóa dữ liệu cũ). Chạy: python3 init_db.py"""
import os
import sqlite3

BASE = os.path.dirname(os.path.abspath(__file__))
DB = os.getenv("DEMO_WEB_DB", os.path.join(BASE, "app.db"))

conn = sqlite3.connect(DB)
cur = conn.cursor()
cur.executescript("""
DROP TABLE IF EXISTS users;
DROP TABLE IF EXISTS products;
CREATE TABLE users (username TEXT PRIMARY KEY, password TEXT NOT NULL, role TEXT NOT NULL);
CREATE TABLE products (name TEXT, price INTEGER);
""")
# Mật khẩu yếu có chủ đích: 'nhanvien01' nằm CUỐI wordlist của kịch bản brute-force web (Bước 3)
cur.executemany("INSERT INTO users VALUES (?, ?, ?)", [
    ("admin", "Adm!n#2026-lab", "admin"),
    ("nhanvien01", "matkhau123", "staff"),
    ("ketoan", "Ketoan@2026", "staff"),
])
cur.executemany("INSERT INTO products VALUES (?, ?)", [
    ("Laptop văn phòng", 15900000), ("Chuột không dây", 250000), ("Bàn phím cơ", 1290000),
    ("Màn hình 24 inch", 3490000), ("Ổ cứng SSD 512GB", 1190000),
])
conn.commit()
conn.close()

files = os.path.join(BASE, "files")
os.makedirs(files, exist_ok=True)
with open(os.path.join(files, "huong_dan.txt"), "w", encoding="utf-8") as f:
    f.write("Hướng dẫn sử dụng cổng thông tin MiniShop nội bộ.\n")
print("Đã tạo", DB)
