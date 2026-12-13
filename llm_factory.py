import os
from dotenv import load_dotenv
from langchain_core.language_models.chat_models import BaseChatModel

load_dotenv()

def get_llm(temperature: float = 0.1) -> BaseChatModel:
    """
    Factory tạo đối tượng LLM dựa trên biến môi trường LLM_PROVIDER.
    Cho phép chuyển đổi linh hoạt giữa Groq, Gemini và Ollama mà không phải sửa code Agent.
    """
    provider = os.getenv("LLM_PROVIDER", "groq").lower()

    if provider == "groq":
        from langchain_groq import ChatGroq
        api_key = os.getenv("GROQ_API_KEY")
        model = os.getenv("GROQ_MODEL", "llama-3.1-8b-instant")
        if not api_key:
            raise ValueError("Thiếu GROQ_API_KEY trong file .env")
        return ChatGroq(
            model_name=model,
            temperature=temperature,
            groq_api_key=api_key
        )

    elif provider == "gemini":
        from langchain_google_genai import ChatGoogleGenerativeAI
        api_key = os.getenv("GEMINI_API_KEY")
        model = os.getenv("GEMINI_MODEL", "gemini-1.5-flash")
        if not api_key:
            raise ValueError("Thiếu GEMINI_API_KEY trong file .env")
        return ChatGoogleGenerativeAI(
            model=model,
            temperature=temperature,
            google_api_key=api_key
        )

    elif provider == "ollama":
        from langchain_ollama import ChatOllama
        base_url = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434")
        model = os.getenv("OLLAMA_MODEL", "qwen2.5-coder:7b")
        return ChatOllama(
            base_url=base_url,
            model=model,
            temperature=temperature
        )

    else:
        raise ValueError(f"LLM_PROVIDER '{provider}' không hợp lệ. Hãy chọn 'groq', 'gemini' hoặc 'ollama'.")

def extract_text(content) -> str:
    """Chuẩn hóa nội dung phản hồi từ nhiều LLM provider (str hoặc list of blocks) về chuỗi str."""
    if hasattr(content, "content"):
        content = content.content
    if isinstance(content, list):
        parts = []
        for item in content:
            if isinstance(item, dict) and "text" in item:
                parts.append(item["text"])
            elif isinstance(item, str):
                parts.append(item)
        return "".join(parts).strip()
    return str(content).strip()

if __name__ == "__main__":
    llm = get_llm()
    provider = os.getenv("LLM_PROVIDER", "groq")
    print(f"[+] Đã khởi tạo thành công LLM Provider: {provider}")
    response = llm.invoke("Phản hồi 'OK' nếu bạn sẵn sàng làm SOC Analyst Agent.")
    print(f"[+] Phản hồi: {response.content}")
