"""
Mini-SOC Dashboard (Giai đoạn 5: G5-01 → G5-04) - Streamlit.

Giao diện (frontend/index.html) giống bản mẫu dashboard.html, chạy như một Streamlit
Custom Component. Python ở đây đảm nhận phần nghiệp vụ:
    - chọn nguồn dữ liệu thực / mô phỏng và đọc file pipeline (data_loader.py)
    - kiểm tra đăng nhập (tài khoản trong .env, không gửi mật khẩu xuống trình duyệt)
    - ghi quyết định phê duyệt chặn IP + gọi response.execute_block() -> SSH tới Gateway (G5-04)

Chạy (từ trong thư mục dashboard/):
    Máy chính (mô phỏng): streamlit run app.py
    SOC Core  (thực)    : streamlit run app.py --server.address 172.16.10.100 --server.port 8501
"""
import hmac
import time
import uuid
from pathlib import Path

import streamlit as st
import streamlit.components.v1 as components

import data_loader as dl
from response import execute_block, gateway_status, response_mode, unblock_ip

AUTO_REFRESH_SEC = int(__import__('os').getenv('MINISOC_REFRESH_SEC', '15'))

st.set_page_config(page_title="Mini SOC · Trung tâm vận hành an ninh", page_icon="🛡️",
                   layout="wide", initial_sidebar_state="collapsed")

# Ẩn khung mặc định của Streamlit, cho giao diện component phủ toàn màn hình
st.markdown("""
<style>
  html, body, .stApp { background: #f5f7fa; }
  header[data-testid="stHeader"], [data-testid="stToolbar"], [data-testid="stDecoration"],
  [data-testid="stStatusWidget"], [data-testid="stSidebar"], #MainMenu, footer { display: none !important; }
  .block-container, [data-testid="stMainBlockContainer"] { padding: 0 !important; max-width: 100% !important; }
  iframe { position: fixed; inset: 0; width: 100vw !important; height: 100vh !important; border: 0; z-index: 1000; }
</style>
""", unsafe_allow_html=True)

_soc_ui = components.declare_component("minisoc", path=str(Path(__file__).resolve().parent / "frontend"))


@st.cache_data(show_spinner=False)
def cached_raw(mode, data_dir, signature):
    return dl.load_raw(mode, Path(data_dir))


@st.cache_resource(show_spinner=False)
def _gateway_cache():
    # Dùng cache_resource: Streamlit chạy lại toàn bộ app.py sau mỗi thao tác, biến toàn cục thường sẽ bị tạo lại
    return {"ts": 0.0, "value": None}


_GW_CACHE = _gateway_cache()
GW_MIN_INTERVAL_SEC = 30   # khoảng cách tối thiểu giữa 2 lần SSH đọc trạng thái (chống spam log trên Gateway)


def cached_gateway_status(fetch=False, force=False):
    """Trạng thái chặn trên Gateway (SSH 'status').
    Mỗi lần SSH sinh log đăng nhập/sudo trên Gateway (Wazuh 5715/5501/5502...), nên KHÔNG SSH ở mỗi lần
    tự làm mới. Chỉ SSH khi: lần đầu (chưa có dữ liệu), chuyên viên mở trang Phê duyệt / bấm "Cập nhật"
    (fetch=True, tối đa 1 lần mỗi 30 giây), hoặc ngay sau khi chặn / gỡ chặn (force=True)."""
    stale = time.time() - _GW_CACHE["ts"] > GW_MIN_INTERVAL_SEC
    if force or _GW_CACHE["value"] is None or (fetch and stale):
        _GW_CACHE["value"], _GW_CACHE["ts"] = gateway_status(), time.time()
    return _GW_CACHE["value"]


def current_blocks(mode, data_dir):
    """Danh sách IP đang bị chặn để hiển thị trên Dashboard:
       - Gateway, chuyên viên chặn (SOC_BLOCK) và tự động chặn (SOC_AUTO): đọc trực tiếp iptables qua SSH;
       - Victim, tự động chặn (firewall-drop): suy ra từ cảnh báo Wazuh rule 651/652;
       - Chế độ mô phỏng / dry-run: suy ra từ nhật ký thao tác (không có chặn thật)."""
    history = dl.load_block_actions(data_dir, 300)
    last = {}
    for a in reversed(history):  # cũ -> mới: thông tin gần nhất cho mỗi (ip, kind)
        last[(a.get("ip"), a.get("kind"), a.get("type"))] = a
    simulated = mode == "mock" or response_mode() != "ssh"
    items, gw_ok, gw_err = [], True, None

    def info(ip, kind):
        b = last.get((ip, kind, "block"), {})
        return {"by": b.get("by"), "incident_id": b.get("incident_id"), "at": b.get("at")}

    if simulated:
        state = {}
        for a in reversed(history):
            if a.get("where") == "Gateway" and a.get("kind") == "manual":
                state[a["ip"]] = a if a.get("type") == "block" else None
        for ip, a in state.items():
            if a:
                items.append({"ip": ip, "where": "Gateway", "kind": "manual", "since_ms": a.get("at_ms"), "expires_ms": None,
                              "can_unblock": True, "simulated": True, **info(ip, "manual")})
    else:
        gs = cached_gateway_status()
        gw_ok, gw_err = gs.get("ok"), gs.get("error")
        for kind in ("manual", "auto"):
            for e in gs.get(kind, []):
                since = e["since"] * 1000 if e.get("since") else None
                items.append({"ip": e["ip"], "where": "Gateway", "kind": kind, "since_ms": since,
                              "expires_ms": since + dl.AR_TIMEOUT_SEC * 1000 if (kind == "auto" and since) else None,
                              "can_unblock": True, "simulated": False, **info(e["ip"], kind)})
    if mode == "live":
        for v in dl.victim_auto_blocks(data_dir):
            items.append({"ip": v["ip"], "where": "Victim", "kind": "auto", "since_ms": v["since_ms"],
                          "expires_ms": v["since_ms"] + dl.AR_TIMEOUT_SEC * 1000, "can_unblock": False,
                          "simulated": False, "by": None, "incident_id": None, "at": None})
    return {"items": items, "gateway_ok": gw_ok, "gateway_error": gw_err, "simulated": simulated,
            "checked_ms": int(_GW_CACHE["ts"] * 1000) if not simulated else None,
            "ar_timeout_sec": dl.AR_TIMEOUT_SEC, "history": history[:50]}


def flash(text):
    st.session_state.flash = {"id": uuid.uuid4().hex, "text": text}


def handle_action(value, mode, data_dir, user, password, config_error):
    ss = st.session_state
    action = value.get("action")

    if action == "login":
        if config_error:
            return
        ok = (hmac.compare_digest(str(value.get("username", "")).encode(), (user or "").encode())
              and hmac.compare_digest(str(value.get("password", "")).encode(), (password or "").encode()))
        if ok:
            ss.user = user
            ss.pop("login_error", None)
            ss.pop("sent_sig", None)
        else:
            time.sleep(1)  # làm chậm dò mật khẩu
            ss.login_error = {"id": uuid.uuid4().hex, "text": "Tên đăng nhập hoặc mật khẩu chưa đúng."}
        return

    if action == "logout":
        for k in ("user", "login_error", "sent_sig"):
            ss.pop(k, None)
        return

    if not ss.get("user"):  # mọi hành động khác đều cần đăng nhập
        return

    if action == "resync":  # giao diện vừa nạp lại, cần gửi lại toàn bộ dữ liệu
        ss.pop("sent_sig", None)
        return

    if action == "refresh":
        st.cache_data.clear()
        flash("Đã tải lại dữ liệu.")
        return

    if action == "blocks":   # mở trang Phê duyệt hoặc bấm "Cập nhật trạng thái chặn"
        cached_gateway_status(fetch=True)
        return

    if action == "unblock":
        return handle_unblock(value, mode, data_dir)

    if action == "decide":
        incident_id = str(value.get("incident_id", ""))
        decision = value.get("decision")
        note = str(value.get("note", "")).strip()[:500]
        if decision not in ("approved", "rejected"):
            return flash("Quyết định không hợp lệ.")
        if decision == "rejected" and not note:
            return flash("Cần nhập lý do từ chối.")
        # IP lấy từ báo cáo của AI Agent trên server, không tin dữ liệu trình duyệt gửi lên
        report = dl.read_report(data_dir, incident_id)
        if not report or not (report.get("report") or {}).get("should_block_ip"):
            return flash("Sự cố không có đề xuất chặn IP.")
        ip = report["report"].get("attacker_ip", "")
        record = {
            "incident_id": incident_id, "ip": ip, "decision": decision, "note": note,
            "by": ss.user, "at": dl.now_vn_str(),
            # Chế độ mô phỏng không bao giờ chặn thật trên Gateway
            "execution": execute_block(ip, incident_id, force_dry_run=(mode == "mock")) if decision == "approved" else None,
        }
        if dl.save_decision(data_dir, record):
            st.cache_data.clear()
            ex = record["execution"]
            if ex:
                dl.save_block_action(data_dir, {"type": "block", "kind": "manual", "where": "Gateway", "ip": ip,
                                                "by": ss.user, "at": record["at"], "at_ms": int(time.time() * 1000),
                                                "incident_id": incident_id, "note": note, "result": ex})
                cached_gateway_status(force=True)
            if not ex:
                flash(f"Đã ghi nhận quyết định từ chối cho {incident_id}.")
            elif ex["executed"]:
                flash(f"{ex['message']} ({ip}) · {incident_id}")
            elif ex["mode"] == "dry-run":
                flash(f"Đã ghi nhận phê duyệt cho {incident_id} (dry-run, không chặn trên Gateway).")
            else:
                flash(f"Đã ghi nhận phê duyệt nhưng CHẶN THẤT BẠI: {ex['message']}")
        else:
            flash("Sự cố này đã có quyết định.")


def handle_unblock(value, mode, data_dir):
    ss = st.session_state
    ip, kind = str(value.get("ip", "")), value.get("kind")
    note = str(value.get("note", "")).strip()[:500]
    if kind not in ("manual", "auto"):
        return flash("Yêu cầu gỡ chặn không hợp lệ.")
    # Chỉ gỡ được IP đang thật sự bị chặn trên Gateway (đọc lại trạng thái mới nhất, không tin dữ liệu trình duyệt)
    cached_gateway_status(force=True)
    blocks = current_blocks(mode, data_dir)["items"]
    if not any(b["ip"] == ip and b["kind"] == kind and b["where"] == "Gateway" and b["can_unblock"] for b in blocks):
        return flash(f"{ip} hiện không bị chặn trên Gateway (có thể đã tự hết hạn).")
    simulated = mode == "mock" or response_mode() != "ssh"
    res = unblock_ip(ip, auto=(kind == "auto"), force_dry_run=simulated)
    dl.save_block_action(data_dir, {"type": "unblock", "kind": kind, "where": "Gateway", "ip": ip, "by": ss.user,
                                    "at": dl.now_vn_str(), "at_ms": int(time.time() * 1000), "note": note, "result": res})
    cached_gateway_status(force=True)
    if res["executed"] or simulated:
        flash(f"Đã gỡ chặn {ip} ({'chặn tự động' if kind == 'auto' else 'do chuyên viên chặn'})"
              f"{' - mô phỏng' if simulated else ''}.")
    else:
        flash(f"GỠ CHẶN THẤT BẠI {ip}: {res['message']}")


def dashboard():
    ss = st.session_state
    mode, data_dir = dl.resolve_source()
    user, password = dl.read_credentials(mode, data_dir)
    config_error = dl.credentials_error(mode, data_dir, user, password)
    if config_error:
        ss.pop("user", None)

    args = {
        "mode": mode,
        "authenticated": bool(ss.get("user")),
        "user": ss.get("user", ""),
        "login_error": ss.get("login_error"),
        "config_error": config_error,
        "demo": list(dl.MOCK_ACCOUNT) if mode == "mock" else None,  # chỉ lộ tài khoản mẫu ở chế độ mô phỏng
        "flash": ss.get("flash"),
        "response_mode": "dry-run" if mode == "mock" else response_mode(),
        "health": dl.health(data_dir) if mode == "live" else {},
    }
    if args["authenticated"]:
        args["blocks"] = current_blocks(mode, data_dir)
    if args["authenticated"]:
        sig = dl.files_signature(data_dir)
        args["sig"] = sig
        # Chỉ gửi dữ liệu khi file thay đổi (tránh gửi lại vài MB mỗi 60 giây)
        args["data"] = None if ss.get("sent_sig") == sig else cached_raw(mode, str(data_dir), sig)
        ss.sent_sig = sig

    value = _soc_ui(key="minisoc", default=None, **args)
    if value and value.get("nonce") != ss.get("last_nonce"):
        ss.last_nonce = value.get("nonce")
        handle_action(value, mode, data_dir, user, password, config_error)
        st.rerun()


# Tự làm mới mỗi AUTO_REFRESH_SEC giây (mặc định 15s): dữ liệu đổi thì giao diện tự cập nhật, kèm sức khỏe dịch vụ
if hasattr(st, "fragment"):
    st.fragment(run_every=AUTO_REFRESH_SEC)(dashboard)()
else:
    dashboard()
