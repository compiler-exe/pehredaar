import os
from pathlib import Path
from dotenv import load_dotenv

# Load .env from repo root or agent/
ROOT_DIR = Path(__file__).resolve().parent.parent
load_dotenv(ROOT_DIR / ".env")
load_dotenv(Path(__file__).resolve().parent / ".env")


class Settings:
    TRUEFOUNDRY_BASE_URL: str = os.getenv(
        "TRUEFOUNDRY_BASE_URL", "https://llm-gateway.truefoundry.com/api/inference/openai"
    )
    TRUEFOUNDRY_API_KEY: str = os.getenv("TRUEFOUNDRY_API_KEY", "")
    PLANNER_MODEL: str = os.getenv("PLANNER_MODEL", "gpt-4o-mini")
    EXTRACTOR_MODEL: str = os.getenv("EXTRACTOR_MODEL", "gpt-4o-mini")

    MCP_SERVER_URL: str = os.getenv("MCP_SERVER_URL", "http://localhost:8001").rstrip("/")
    X_GATEWAY_SECRET: str = os.getenv("X_GATEWAY_SECRET", "")

    TARGET_BASE_URL: str = os.getenv(
        "TARGET_BASE_URL", "https://triplite-pehredaar.vercel.app"
    ).rstrip("/")

    SUPABASE_URL: str = os.getenv("SUPABASE_URL", "")
    SUPABASE_SERVICE_KEY: str = os.getenv("SUPABASE_SERVICE_KEY", "")

    MAX_STEPS: int = int(os.getenv("MAX_STEPS", "25"))
    MAX_MINUTES: int = int(os.getenv("MAX_MINUTES", "20"))
    APPROVAL_TIMEOUT_SECONDS: int = int(os.getenv("APPROVAL_TIMEOUT_SECONDS", "900"))
    APPROVAL_POLL_SECONDS: float = float(os.getenv("APPROVAL_POLL_SECONDS", "1"))
    SKILLS_DIR: Path = ROOT_DIR / "skills"


settings = Settings()
