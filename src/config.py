import math
import os
from pathlib import Path

from dotenv import load_dotenv

load_dotenv(Path(__file__).resolve().parent.parent / ".env")

PROJECT_ROOT = Path(__file__).resolve().parent.parent
MODELS_DIR = PROJECT_ROOT / "models"
KNOWLEDGE_DIR = PROJECT_ROOT / "knowledge"
DATA_DIR = PROJECT_ROOT / "data"
DATABASE_DIR = PROJECT_ROOT / "database"
DB_PATH = DATABASE_DIR / "ids_events.db"
CICIDS2017_DIR = Path(
    os.getenv(
        "CICIDS2017_DIR",
        r"C:\Users\Vanita Bhoj\Downloads\dataset\CICIDS2017 Dataset",
    )
)

# Risk weights from synopsis equation (4.1): R = w1*S + w2*C + w3*A + w4*H + w5*E
RISK_WEIGHTS = {
    "severity": float(os.getenv("W_SEVERITY", "0.25")),
    "confidence": float(os.getenv("W_CONFIDENCE", "0.25")),
    "anomaly": float(os.getenv("W_ANOMALY", "0.20")),
    "history": float(os.getenv("W_HISTORY", "0.15")),
    "context": float(os.getenv("W_CONTEXT", "0.15")),
}

CORRELATION_WINDOW_SECONDS = int(os.getenv("CORRELATION_WINDOW_SECONDS", "300"))
STREAM_RATE = float(os.getenv("STREAM_RATE", "80"))
MAX_STORED_EVENTS = int(os.getenv("MAX_STORED_EVENTS", "12000"))


def _normalize_llm_provider(value: str | None) -> str:
    provider = ("openrouter" if value is None else value).strip().casefold()
    if provider == "openrouter":
        return provider
    if provider in {"none", "disabled"}:
        return "none"
    raise ValueError(
        f"Unsupported LLM_PROVIDER {provider!r}. "
        "Supported values are 'openrouter', 'none', and 'disabled'."
    )


def _positive_float_env(name: str, default: str) -> float:
    raw_value = os.getenv(name, default)
    try:
        value = float(raw_value)
    except ValueError as exc:
        raise ValueError(f"{name} must be a positive number of seconds.") from exc
    if not math.isfinite(value) or value <= 0:
        raise ValueError(f"{name} must be a positive number of seconds.")
    return value


LLM_PROVIDER = _normalize_llm_provider(os.getenv("LLM_PROVIDER"))
OPENROUTER_API_KEY = os.getenv("OPENROUTER_API_KEY", "")
OPENROUTER_MODEL = os.getenv("OPENROUTER_MODEL", "openai/gpt-5.2")
OPENROUTER_SITE_URL = os.getenv("OPENROUTER_SITE_URL", "http://localhost:3000")
OPENROUTER_SITE_NAME = os.getenv("OPENROUTER_SITE_NAME", "Agentic AI IDS")
OPENROUTER_TIMEOUT_SECONDS = _positive_float_env(
    "OPENROUTER_TIMEOUT_SECONDS", "30"
)
OPENAI_API_KEY = os.getenv("OPENAI_API_KEY", "")
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "")
AUTH_PORTS = {21, 22, 23, 3389}
