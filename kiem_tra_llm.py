"""
kiem_tra_llm.py - Kiểm tra nhanh từng model trong chuỗi LLM dự phòng của minisoc-agent.
Chạy trong thư mục dự án:  .venv/bin/python kiem_tra_llm.py
  - In thứ tự chuỗi model đọc từ .env (LLM_PROVIDER + GEMINI_MODEL, GEMINI_FALLBACK_MODELS, GROQ_FALLBACK_MODELS)
  - Gửi 1 câu hỏi ngắn tới từng model, báo OK / lỗi (không in khóa API)
Thêm "--list" để liệt kê các model Gemini mà khóa API của bạn dùng được.
"""
import json
import os
import sys
import time
import urllib.request

import llm_factory  # noqa: F401  nạp .env
from agent_service import MODEL_ENV, build_chain


def list_gemini():
    key = os.environ.get("GEMINI_API_KEY", "")
    if not key:
        sys.exit("Thiếu GEMINI_API_KEY trong .env")
    url = "https://generativelanguage.googleapis.com/v1beta/models?pageSize=200&key=" + key
    with urllib.request.urlopen(url, timeout=20) as r:
        models = json.load(r)["models"]
    names = sorted(m["name"].split("/")[1] for m in models if "generateContent" in m.get("supportedGenerationMethods", []))
    print("Model Gemini dùng được với khóa của bạn:")
    for n in names:
        print("  ", n)


def check_chain():
    chain = build_chain()
    print("Chuỗi LLM (thứ tự thử):", " -> ".join(f"{p}:{m or 'mặc định'}" for p, m in chain))
    ok = 0
    for prov, model in chain:
        saved = {k: os.environ.get(k) for k in ("LLM_PROVIDER", MODEL_ENV.get(prov, "LLM_PROVIDER"))}
        try:
            os.environ["LLM_PROVIDER"] = prov
            if model and prov in MODEL_ENV:
                os.environ[MODEL_ENV[prov]] = model
            llm = llm_factory.get_llm(temperature=0)
            for name, value in (("timeout", 60), ("request_timeout", 60), ("max_retries", 0)):
                if hasattr(llm, name):
                    try:
                        setattr(llm, name, value)
                    except Exception:
                        pass
            t = time.time()
            text = llm_factory.extract_text(llm.invoke("Trả lời đúng 1 từ: OK")).strip()
            print(f"  [OK]  {prov}:{model:<28} {time.time() - t:5.1f}s  -> {text[:20]}")
            ok += 1
        except Exception as e:
            print(f"  [LỖI] {prov}:{model:<28} {type(e).__name__}: {str(e)[:160]}")
        finally:
            for k, v in saved.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
    print(f"\n{ok}/{len(chain)} model dùng được. Model [LỖI] do sai tên (404) thì sửa/xóa khỏi .env; "
          "lỗi 503/429 là đang quá tải/giới hạn tạm thời - vẫn có thể giữ trong chuỗi.")


if __name__ == "__main__":
    list_gemini() if "--list" in sys.argv else check_chain()

