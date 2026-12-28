use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::fs;

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct AppConfig {
    #[serde(default = "default_masking_enabled")]
    pub masking_enabled: bool,
    pub rules: Vec<MaskingRule>,
    #[serde(default)]
    pub tls: Option<TlsConfig>,
    #[serde(default)]
    pub upstream_tls: bool,
    #[serde(default)]
    pub telemetry: Option<TelemetryConfig>,
    #[serde(default)]
    pub api: Option<ApiConfig>,
    #[serde(default)]
    pub limits: Option<LimitsConfig>,
    #[serde(default)]
    pub health_check: Option<HealthCheckConfig>,
    #[serde(default)]
    pub audit: Option<AuditConfig>,
    #[serde(default)]
    pub logging: Option<LoggingConfig>,
    #[serde(default)]
    pub masking: Option<MaskingConfig>,
}

/// What to do when a masking rule cannot be applied to a value.
#[derive(Debug, Deserialize, Serialize, Clone, Copy, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum MaskingOnError {
    /// Forward the unmasked value and count the error (historic behavior).
    #[default]
    Passthrough,
    /// Close the client connection instead of forwarding an unmasked value.
    DropConnection,
}

#[derive(Debug, Deserialize, Serialize, Clone, Default)]
pub struct MaskingConfig {
    #[serde(default)]
    pub on_error: MaskingOnError,
}

impl AppConfig {
    /// Effective policy for masking failures.
    pub fn masking_on_error(&self) -> MaskingOnError {
        self.masking
            .as_ref()
            .map(|m| m.on_error)
            .unwrap_or_default()
    }
}

/// Controls how much real data may appear in logs served by the management API.
#[derive(Debug, Deserialize, Serialize, Clone, Default)]
pub struct LoggingConfig {
    /// Include (a truncated preview of) the original, unmasked value and full
    /// SQL text in `/logs`. Defaults to `false`; enable only for local debugging.
    #[serde(default)]
    pub include_original: bool,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct LimitsConfig {
    /// Maximum number of concurrent connections (default: unlimited)
    #[serde(default)]
    pub max_connections: Option<usize>,

    /// Rate limit: max new connections per second (default: unlimited)
    #[serde(default)]
    pub connections_per_second: Option<u32>,

    /// Timeout for establishing upstream connection in seconds (default: 30)
    #[serde(default = "default_connect_timeout")]
    pub connect_timeout_secs: u64,

    /// Idle timeout in seconds - close connection after no activity (default: 300)
    #[serde(default = "default_idle_timeout")]
    pub idle_timeout_secs: u64,

    /// Maximum concurrent upstream sessions (default: unlimited)
    #[serde(default)]
    pub upstream_pool_size: Option<usize>,

    /// Max time to wait for an upstream slot before rejecting (default: 5)
    #[serde(default = "default_upstream_pool_wait_timeout")]
    pub upstream_pool_wait_timeout_secs: u64,
}

impl LimitsConfig {
    /// Returns a warning when the upstream pool is so small that it effectively
    /// serializes client connections (a slot is held for a whole connection).
    pub fn pool_size_warning(&self) -> Option<&'static str> {
        match self.upstream_pool_size {
            Some(n) if n < 2 => Some(
                "limits.upstream_pool_size < 2 allows at most one concurrent client connection; \
                 other clients are rejected after upstream_pool_wait_timeout_secs",
            ),
            _ => None,
        }
    }
}

fn default_connect_timeout() -> u64 {
    30
}

fn default_idle_timeout() -> u64 {
    300 // 5 minutes
}

fn default_upstream_pool_wait_timeout() -> u64 {
    5
}

/// Health check configuration for upstream database
#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct HealthCheckConfig {
    /// Enable upstream health checks (default: true)
    #[serde(default = "default_health_enabled")]
    pub enabled: bool,

    /// Interval between health checks in seconds (default: 10)
    #[serde(default = "default_health_interval")]
    pub interval_secs: u64,

    /// Timeout for health check connection in seconds (default: 5)
    #[serde(default = "default_health_timeout")]
    pub timeout_secs: u64,

    /// Number of consecutive failures before marking unhealthy (default: 3)
    #[serde(default = "default_unhealthy_threshold")]
    pub unhealthy_threshold: u32,

    /// Number of consecutive successes before marking healthy (default: 1)
    #[serde(default = "default_healthy_threshold")]
    pub healthy_threshold: u32,
}

impl Default for HealthCheckConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            interval_secs: 10,
            timeout_secs: 5,
            unhealthy_threshold: 3,
            healthy_threshold: 1,
        }
    }
}

fn default_health_enabled() -> bool {
    true
}

fn default_health_interval() -> u64 {
    10
}

fn default_health_timeout() -> u64 {
    5
}

fn default_unhealthy_threshold() -> u32 {
    3
}

fn default_healthy_threshold() -> u32 {
    1
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct ApiConfig {
    /// API key for authenticating management API requests.
    /// If set, all sensitive endpoints require `X-API-Key` header.
    #[serde(default)]
    pub api_key: Option<String>,

    /// JWT secret for token-based authentication.
    /// If set, endpoints also accept `Authorization: Bearer <token>` header.
    #[serde(default)]
    pub jwt_secret: Option<String>,

    /// Browser origins allowed to call the management API (CORS).
    /// Empty = `http://localhost:3000` and `http://127.0.0.1:3000` (bundled web UI).
    /// Changing this requires a restart.
    #[serde(default)]
    pub cors_allowed_origins: Vec<String>,
}

/// Audit event types to log
#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AuditEventType {
    AuthAttempt,
    ConfigChange,
    RuleAdded,
    RuleDeleted,
    RulesImported,
    ConfigReload,
    DatabaseScan,
    SchemaQuery,
    ApiAccess,
}

/// Configuration for audit logging
#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct AuditConfig {
    /// Enable audit logging (default: true)
    #[serde(default = "default_audit_enabled")]
    pub enabled: bool,

    /// Log to stdout in addition to file (default: false)
    #[serde(default)]
    pub log_to_stdout: bool,

    /// Path to audit log file (optional)
    #[serde(default)]
    pub log_file: Option<String>,

    /// Enable log rotation (default: true)
    #[serde(default = "default_audit_rotation")]
    pub rotation_enabled: bool,

    /// Maximum log file size in bytes before rotation (default: 10MB)
    #[serde(default = "default_audit_max_size")]
    pub max_file_size_bytes: u64,

    /// Maximum number of rotated files to keep (default: 5)
    #[serde(default = "default_audit_max_files")]
    pub max_rotated_files: usize,

    /// Events to log (if empty, logs all events)
    #[serde(default)]
    pub events: Vec<AuditEventType>,
}

fn default_audit_enabled() -> bool {
    true
}

fn default_audit_rotation() -> bool {
    true
}

fn default_audit_max_size() -> u64 {
    10 * 1024 * 1024 // 10 MB
}

fn default_audit_max_files() -> usize {
    5
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            log_to_stdout: false,
            log_file: None,
            rotation_enabled: true,
            max_file_size_bytes: default_audit_max_size(),
            max_rotated_files: default_audit_max_files(),
            events: vec![],
        }
    }
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct TlsConfig {
    pub enabled: bool,
    pub cert_path: String,
    pub key_path: String,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct TelemetryConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_otlp_endpoint")]
    pub otlp_endpoint: String,
    #[serde(default = "default_service_name")]
    pub service_name: String,
}

fn default_otlp_endpoint() -> String {
    "http://localhost:4317".to_string()
}

fn default_service_name() -> String {
    "iron-veil".to_string()
}

fn default_masking_enabled() -> bool {
    true
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct MaskingRule {
    pub table: Option<String>,
    pub column: String,
    pub strategy: String,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            masking_enabled: true,
            rules: vec![],
            tls: None,
            upstream_tls: false,
            telemetry: None,
            api: None,
            limits: None,
            health_check: None,
            audit: None,
            logging: None,
            masking: None,
        }
    }
}

impl AppConfig {
    pub fn load(path: &str) -> Result<Self> {
        let content = fs::read_to_string(path)?;
        let config: AppConfig = serde_yaml_ng::from_str(&content)?;
        Ok(config)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits_with_pool(size: Option<usize>) -> LimitsConfig {
        LimitsConfig {
            max_connections: None,
            connections_per_second: None,
            connect_timeout_secs: 30,
            idle_timeout_secs: 300,
            upstream_pool_size: size,
            upstream_pool_wait_timeout_secs: 5,
        }
    }

    #[test]
    fn masking_on_error_defaults_to_passthrough_and_parses() {
        let cfg: AppConfig = serde_yaml_ng::from_str("rules: []\n").unwrap();
        assert_eq!(cfg.masking_on_error(), MaskingOnError::Passthrough);
        let cfg: AppConfig =
            serde_yaml_ng::from_str("rules: []\nmasking:\n  on_error: drop_connection\n").unwrap();
        assert_eq!(cfg.masking_on_error(), MaskingOnError::DropConnection);
        let cfg: AppConfig = serde_yaml_ng::from_str("rules: []\nmasking: {}\n").unwrap();
        assert_eq!(cfg.masking_on_error(), MaskingOnError::Passthrough);
    }

    #[test]
    fn masking_on_error_rejects_unknown_value() {
        let res: Result<AppConfig, _> =
            serde_yaml_ng::from_str("rules: []\nmasking:\n  on_error: ignore\n");
        assert!(res.is_err());
    }

    #[test]
    fn pool_size_warning_only_for_tiny_pools() {
        assert!(limits_with_pool(Some(0)).pool_size_warning().is_some());
        assert!(limits_with_pool(Some(1)).pool_size_warning().is_some());
        assert!(limits_with_pool(None).pool_size_warning().is_none());
        assert!(limits_with_pool(Some(2)).pool_size_warning().is_none());
    }

    #[test]
    fn shipped_proxy_yaml_allows_concurrency() {
        let cfg: AppConfig = serde_yaml_ng::from_str(include_str!("../proxy.yaml"))
            .expect("shipped proxy.yaml must parse");
        let size = cfg.limits.and_then(|l| l.upstream_pool_size);
        assert!(
            size.is_none_or(|n| n >= 2),
            "shipped pool size {size:?} serializes clients"
        );
    }

    #[test]
    fn config_without_new_keys_still_parses() {
        let cfg: AppConfig = serde_yaml_ng::from_str("rules: []\napi:\n  api_key: k\n").unwrap();
        assert!(cfg.logging.is_none());
        assert!(cfg.api.unwrap().cors_allowed_origins.is_empty());
    }

    #[test]
    fn test_config_load_valid_yaml() {
        let yaml = r#"
masking_enabled: true
upstream_tls: false
rules:
  - table: "users"
    column: "email"
    strategy: "email"
  - column: "phone"
    strategy: "phone"
"#;
        let config: AppConfig = serde_yaml_ng::from_str(yaml).unwrap();

        assert!(config.masking_enabled);
        assert!(!config.upstream_tls);
        assert_eq!(config.rules.len(), 2);
        assert_eq!(config.rules[0].table, Some("users".to_string()));
        assert_eq!(config.rules[0].column, "email");
        assert_eq!(config.rules[0].strategy, "email");
        assert_eq!(config.rules[1].table, None);
    }

    #[test]
    fn test_config_defaults() {
        let yaml = r#"
rules: []
"#;
        let config: AppConfig = serde_yaml_ng::from_str(yaml).unwrap();

        assert!(config.masking_enabled); // Should default to true
        assert!(!config.upstream_tls); // Should default to false
        assert!(config.tls.is_none()); // Should default to None
    }

    #[test]
    fn test_config_with_tls() {
        let yaml = r#"
masking_enabled: true
upstream_tls: true
tls:
  enabled: true
  cert_path: "certs/server.crt"
  key_path: "certs/server.key"
rules: []
"#;
        let config: AppConfig = serde_yaml_ng::from_str(yaml).unwrap();

        assert!(config.upstream_tls);
        assert!(config.tls.is_some());

        let tls = config.tls.unwrap();
        assert!(tls.enabled);
        assert_eq!(tls.cert_path, "certs/server.crt");
        assert_eq!(tls.key_path, "certs/server.key");
    }

    #[test]
    fn test_invalid_yaml_fails() {
        let yaml = r#"
invalid yaml content {{
"#;
        let result: Result<AppConfig, _> = serde_yaml_ng::from_str(yaml);
        assert!(result.is_err());
    }

    #[test]
    fn test_missing_required_fields_fails() {
        let yaml = r#"
masking_enabled: true
"#;
        let result: Result<AppConfig, _> = serde_yaml_ng::from_str(yaml);
        assert!(result.is_err()); // Should fail because 'rules' is missing
    }

    #[test]
    fn test_limits_defaults_include_upstream_pool_settings() {
        let yaml = r#"
rules: []
limits: {}
"#;
        let config: AppConfig = serde_yaml_ng::from_str(yaml).unwrap();
        let limits = config.limits.expect("limits should be present");

        assert_eq!(limits.connect_timeout_secs, 30);
        assert_eq!(limits.idle_timeout_secs, 300);
        assert_eq!(limits.upstream_pool_wait_timeout_secs, 5);
        assert_eq!(limits.upstream_pool_size, None);
    }

    #[test]
    fn test_limits_parses_upstream_pool_settings() {
        let yaml = r#"
rules: []
limits:
  upstream_pool_size: 50
  upstream_pool_wait_timeout_secs: 12
"#;
        let config: AppConfig = serde_yaml_ng::from_str(yaml).unwrap();
        let limits = config.limits.expect("limits should be present");

        assert_eq!(limits.upstream_pool_size, Some(50));
        assert_eq!(limits.upstream_pool_wait_timeout_secs, 12);
    }

    #[test]
    fn test_health_check_defaults() {
        let hc = HealthCheckConfig::default();
        assert!(hc.enabled);
        assert_eq!(hc.interval_secs, 10);
        assert_eq!(hc.timeout_secs, 5);
        assert_eq!(hc.unhealthy_threshold, 3);
        assert_eq!(hc.healthy_threshold, 1);

        let parsed: HealthCheckConfig = serde_yaml_ng::from_str("{}").unwrap();
        assert_eq!(parsed.interval_secs, hc.interval_secs);
    }

    #[test]
    fn test_audit_defaults() {
        let audit = AuditConfig::default();
        assert!(audit.enabled);
        assert!(!audit.log_to_stdout);
        assert!(audit.log_file.is_none());
        assert!(audit.rotation_enabled);
        assert!(audit.events.is_empty());
    }

    #[test]
    fn test_telemetry_defaults() {
        let t: TelemetryConfig = serde_yaml_ng::from_str("{}").unwrap();
        assert!(!t.enabled);
        assert_eq!(t.otlp_endpoint, "http://localhost:4317");
        assert_eq!(t.service_name, "iron-veil");
    }

    #[test]
    fn test_app_config_default() {
        let config = AppConfig::default();
        assert!(config.masking_enabled);
        assert!(config.rules.is_empty());
        assert!(config.tls.is_none());
        assert!(!config.upstream_tls);
        assert!(config.api.is_none());
    }

    #[test]
    fn test_load_reads_file_and_errors_when_missing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("proxy.yaml");
        std::fs::write(&path, "rules: []\n").unwrap();

        let config = AppConfig::load(path.to_str().unwrap()).unwrap();
        assert!(config.masking_enabled);

        assert!(AppConfig::load(dir.path().join("missing.yaml").to_str().unwrap()).is_err());
    }

    #[test]
    fn test_config_yaml_roundtrip() {
        let yaml = "masking_enabled: false\nrules:\n  - column: email\n    strategy: email\n";
        let config: AppConfig = serde_yaml_ng::from_str(yaml).unwrap();
        let out = serde_yaml_ng::to_string(&config).unwrap();
        let again: AppConfig = serde_yaml_ng::from_str(&out).unwrap();

        assert!(!again.masking_enabled);
        assert_eq!(again.rules.len(), 1);
        assert_eq!(again.rules[0].column, "email");
    }
}
