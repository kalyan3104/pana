from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    node_api_url: str = "http://127.0.0.1:29380"
    database_url: str = "sqlite:///./pana_ai_analytics.db"
    allowed_node_urls: list[str] = []
    node_aliases: dict[str, str] = {}
    redis_url: str | None = None
    llm_provider: str = "deterministic"  # deterministic | openai_compatible | gemini
    llm_base_url: str | None = None
    llm_model: str = "gpt-4o-mini"
    llm_api_key: str | None = None
    request_timeout_secs: float = 5.0

    model_config = {"env_prefix": "PANA_AI_"}


settings = Settings()
