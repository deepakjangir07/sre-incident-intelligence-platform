"""Runtime configuration. Every setting can be overridden with an SW_* environment variable or a .env file."""

from typing import List, Set

from pydantic_settings import BaseSettings, SettingsConfigDict


def _split(value: str) -> List[str]:
    return [item.strip() for item in value.split(",") if item.strip()]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="SW_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # --- application ---------------------------------------------------------------
    app_name: str = "SentinelWatch"
    environment: str = "dev"
    database_url: str = "sqlite:///./sentinelwatch.db"
    auto_migrate: bool = True  # run Alembic migrations on startup (False = create_all, used by tests)
    seed_defaults: bool = True  # create a simulated webhook channel and default rules on first start

    # --- security (ADR-006) --------------------------------------------------------
    api_keys: str = "dev-key-change-me"  # admin scope (comma-separated)
    ingest_keys: str = ""  # ingest-only scope (comma-separated)
    require_auth_for_reads: bool = False
    cors_origins: str = "*"

    # --- ingestion ------------------------------------------------------------------
    max_batch_size: int = 1000
    max_file_records: int = 50_000
    max_upload_bytes: int = 10 * 1024 * 1024
    redaction_enabled: bool = True

    # --- logging ----------------------------------------------------------------------
    log_level: str = "INFO"
    log_format: str = "json"  # json | console

    # --- worker -----------------------------------------------------------------------
    embedded_worker: bool = True  # run the scheduler inside the API process
    worker_tick_s: float = 5.0
    lease_ttl_s: int = 30
    analyze_interval_s: int = 30
    notify_interval_s: int = 5
    train_interval_s: int = 600
    retention_interval_s: int = 3600
    prober_concurrency: int = 20

    # --- detection ----------------------------------------------------------------------
    signal_cooldown_s: int = 300
    stat_enabled: bool = True
    stat_z_threshold: float = 3.5
    stat_baseline_points: int = 60
    stat_min_points: int = 30
    stat_consecutive: int = 2
    ml_enabled: bool = True
    ml_min_samples: int = 240
    ml_train_days: int = 7
    ml_retrain_interval_s: int = 21600
    ml_warn_percentile: float = 99.5
    ml_crit_percentile: float = 99.9
    ml_guard_z: float = 6.0  # feature-range guard (robust sigmas)
    model_dir: str = "./models"
    new_pattern_window_s: int = 600
    new_pattern_service_age_s: int = 3600  # only flag new patterns on services with this much history
    # error spikes (Poisson tail test on per-minute error counts)
    error_spike_p_value: float = 1e-4
    error_spike_min_count: int = 5
    error_spike_min_ratio: float = 3.0
    # error-rate increases (two-proportion z-test, recent window vs baseline)
    error_rate_window_min: int = 3
    error_rate_min_events: int = 20
    error_rate_min_increase: float = 0.05
    error_rate_z: float = 4.0
    # behaviour: log-mix shift (Jensen-Shannon divergence)
    pattern_shift_jsd: float = 0.25
    pattern_shift_min_events: int = 30
    pattern_shift_window_min: int = 5
    # repeated failures
    repeat_window_s: int = 900
    repeat_min_count: int = 10
    repeat_min_minutes: int = 5
    flap_window_s: int = 1800
    flap_min_transitions: int = 3
    reopen_alert_count: int = 2
    # correlated incidents
    co_occurrence_window_s: int = 180

    # --- incidents ------------------------------------------------------------------------
    correlation_window_s: int = 600
    auto_resolve_s: int = 600
    reopen_window_s: int = 1800
    escalate_after_s: int = 900

    # --- notifications ----------------------------------------------------------------------
    notify_max_attempts: int = 5
    notify_backoff_base_s: int = 30
    webhook_timeout_s: float = 5.0
    webhook_secret: str = ""  # enables HMAC-SHA256 signatures on outgoing webhooks
    simulated_failure_rate: float = 0.0

    # --- AI incident summaries ---------------------------------------------------------------
    # "none" = built-in narrative engine only. "anthropic" = also ask Claude to write the summary
    # (incident facts are sent to the API; logs are already redacted at ingestion).
    llm_provider: str = "none"
    llm_api_key: str = ""
    llm_model: str = "claude-haiku-5-5"
    llm_base_url: str = "https://api.anthropic.com"
    llm_timeout_s: float = 20.0

    # --- retention (days) ----------------------------------------------------------------------
    retention_events_days: int = 7
    retention_metrics_days: int = 14
    retention_checks_days: int = 14
    retention_stats_days: int = 90
    retention_anomalies_days: int = 30

    @property
    def admin_key_set(self) -> Set[str]:
        return set(_split(self.api_keys))

    @property
    def ingest_key_set(self) -> Set[str]:
        return set(_split(self.ingest_keys))

    @property
    def cors_origin_list(self) -> List[str]:
        return _split(self.cors_origins)
