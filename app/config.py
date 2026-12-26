from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()

ROOT_DIR = Path(__file__).resolve().parent.parent
SCENARIOS_DIR = ROOT_DIR / "scenarios"
RUNBOOKS_DIR = ROOT_DIR / "runbooks"


@dataclass(frozen=True)
class Settings:
    llm_provider: str = "offline"  # offline | openai | gemini | ollama
    llm_api_key: str = ""
    llm_model: str = "gpt-4o-mini"
    llm_base_url: str = ""
    db_path: Path = ROOT_DIR / "netops_rca.db"
    max_agent_steps: int = 8

    @property
    def llm_enabled(self) -> bool:
        p = self.llm_provider.lower()
        if p == "offline":
            return False
        if p == "ollama":
            return True
        return bool(self.llm_api_key)


def load_settings() -> Settings:
    provider = os.getenv("LLM_PROVIDER", "offline").strip().lower()
    default_model = {
        "openai": "gpt-4o-mini",
        "gemini": "gemini-2.5-flash",
        "ollama": "llama3.1:8b",
    }.get(provider, "gpt-4o-mini")
    return Settings(
        llm_provider=provider,
        llm_api_key=os.getenv("LLM_API_KEY", "").strip(),
        llm_model=os.getenv("LLM_MODEL", default_model).strip() or default_model,
        llm_base_url=os.getenv("LLM_BASE_URL", "").strip().rstrip("/"),
        db_path=Path(os.getenv("DB_PATH", str(ROOT_DIR / "netops_rca.db"))),
    )
