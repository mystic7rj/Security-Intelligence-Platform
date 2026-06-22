"""
Application configuration via Pydantic BaseSettings.

All config is loaded from environment variables / .env file.
No secrets are hardcoded — see .env.example for required variables.
"""

from pathlib import Path

from pydantic_settings import BaseSettings


def _ensure_dir(path: Path) -> Path:
    """Create directory if it doesn't exist, return the path."""
    if not path.is_absolute():
        path = Path(__file__).resolve().parent.parent / path
    path.mkdir(parents=True, exist_ok=True)
    return path


class Settings(BaseSettings):
    """Central configuration loaded from environment variables."""

    NVD_API_KEY: str = ""
    OTX_API_KEY: str = ""
    ABUSEIPDB_API_KEY: str = ""
    OTX_BASE_URL: str = "https://otx.alienvault.com/api/v1"
    ABUSEIPDB_BASE_URL: str = "https://api.abuseipdb.com/api/v2"
    DATA_DIR: Path = Path(__file__).resolve().parent.parent / "data" / "raw"
    PROCESSED_DATA_DIR: str = "data/processed"
    MIN_DESCRIPTION_LENGTH: int = 10
    MAX_FEATURES: int = 100
    MODELS_DIR: str = "data/models"
    TEST_SIZE: float = 0.2
    RANDOM_STATE: int = 42
    RF_N_ESTIMATORS: int = 100
    RF_MAX_DEPTH: int = 10
    SVM_KERNEL: str = "rbf"
    SVM_C: float = 1.0
    NN_HIDDEN_LAYERS: list[int] = [64, 32, 16]
    NN_DROPOUT_RATE: float = 0.3
    NN_LEARNING_RATE: float = 0.001
    NN_EPOCHS: int = 50
    NN_BATCH_SIZE: int = 32
    EARLY_STOPPING_PATIENCE: int = 5
    DEFAULT_MODEL: str = "svm"
    PREDICTION_CONFIDENCE_THRESHOLD: float = 0.5
    MODEL_SELECTION_METRIC: str = "f1"
    CHROMA_PERSIST_DIR: str = "data/chroma"
    CHROMA_COLLECTION_NAME: str = "threat_intelligence"
    EMBEDDING_MODEL: str = "all-MiniLM-L6-v2"
    MAX_RETRIEVAL_RESULTS: int = 5
    # Cosine similarity from all-MiniLM-L6-v2 for relevant CVE matches
    # typically lands in the 0.4-0.6 range, so 0.7 silently filtered out
    # every real result. 0.3 keeps genuinely related hits and drops noise.
    SIMILARITY_THRESHOLD: float = 0.3
    LLM_API_KEY: str = ""
    LLM_MODEL: str = "gpt-3.5-turbo"
    LLM_MAX_TOKENS: int = 1000
    LLM_TEMPERATURE: float = 0.3
    LLM_BASE_URL: str = "https://api.openai.com/v1"
    LLM_SYSTEM_PROMPT: str = (
        "You are a senior security analyst. Translate technical findings into "
        "business executive language. Avoid jargon and focus on business impact "
        "and recommended actions."
    )
    MAX_CONTEXT_RECORDS: int = 5
    REPORT_OUTPUT_DIR: str = "data/reports"
    CORRELATION_WINDOW_HOURS: int = 24
    CORRELATION_MIN_SCORE: float = 0.6
    IMPACT_CRITICAL_THRESHOLD: float = 8.0
    IMPACT_HIGH_THRESHOLD: float = 6.0
    IMPACT_MEDIUM_THRESHOLD: float = 4.0
    ALERT_OUTPUT_DIR: str = "data/alerts"
    MAX_ALERTS_PER_RUN: int = 50
    CORRELATION_RULE_WEIGHT_SAME_MITRE_TECHNIQUE: float = 0.8
    CORRELATION_RULE_WEIGHT_SAME_SOURCE_HIGH_SEVERITY: float = 0.7
    CORRELATION_RULE_WEIGHT_TEMPORAL_CLUSTERING: float = 0.6
    CORRELATION_RULE_WEIGHT_KEYWORD_OVERLAP: float = 0.5
    CORRELATION_HIGH_SEVERITY_THRESHOLD: float = 7.0
    CORRELATION_KEYWORD_OVERLAP_THRESHOLD: float = 0.3
    BLAST_RADIUS_MODERATE_MIN_RECORDS: int = 3
    BLAST_RADIUS_WIDESPREAD_MIN_RECORDS: int = 5
    BLAST_RADIUS_CRITICAL_MIN_RECORDS: int = 8
    CLI_APP_NAME: str = "SecIntel"
    CLI_VERSION: str = "1.0.0"
    DASHBOARD_REFRESH_RATE: int = 5
    MAX_TABLE_ROWS: int = 20
    CLI_OUTPUT_FORMAT_DEFAULT: str = "table"
    CLI_OUTPUT_FORMAT_CHOICES: list[str] = ["table", "json"]
    CLI_ALERT_COLOR_CRITICAL: str = "red"
    CLI_ALERT_COLOR_HIGH: str = "yellow"
    CLI_ALERT_COLOR_MEDIUM: str = "blue"
    CLI_ALERT_COLOR_LOW: str = "green"
    CLI_SEVERITY_CRITICAL_MIN: float = 9.0
    CLI_SEVERITY_HIGH_MIN: float = 7.0
    CLI_SEVERITY_MEDIUM_MIN: float = 4.0
    CLI_SEVERITY_LOW_MIN: float = 0.0
    LOG_LEVEL: str = "INFO"
    REQUEST_TIMEOUT: int = 30

    model_config = {
        "env_file": Path(__file__).resolve().parent.parent / ".env",
        "env_file_encoding": "utf-8",
    }

    def ensure_directories(self) -> None:
        """Create all required data directories if they don't exist."""
        _ensure_dir(self.DATA_DIR)
        _ensure_dir(Path(self.PROCESSED_DATA_DIR))
        _ensure_dir(Path(self.MODELS_DIR))
        _ensure_dir(Path(self.CHROMA_PERSIST_DIR))
        _ensure_dir(Path(self.ALERT_OUTPUT_DIR))
        _ensure_dir(Path(self.REPORT_OUTPUT_DIR))


def get_settings() -> Settings:
    """Return a Settings instance (call per-use to pick up env changes)."""
    settings = Settings()
    settings.ensure_directories()
    return settings
