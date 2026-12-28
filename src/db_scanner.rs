//! Database Scanner Module
//!
//! Provides real database introspection capabilities for PII detection.
//! Queries `information_schema` for column metadata and samples actual data.

use crate::scanner::{PiiScanner, PiiType};
use crate::state::DbProtocol;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Arc, LazyLock};
use std::time::Duration;
use thiserror::Error;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_postgres::config::SslMode;
use tokio_postgres::{Client, NoTls};
use tracing::{debug, info, instrument, warn};

/// Error types for database scanning operations
#[derive(Error, Debug)]
pub enum ScanError {
    #[error("Database connection failed: {0}")]
    ConnectionFailed(String),
    #[error("Query execution failed: {0}")]
    QueryFailed(String),
    #[error("Unsupported database protocol: {0:?}")]
    UnsupportedProtocol(DbProtocol),
    #[error("Authentication required: please provide database credentials")]
    AuthRequired,
    #[error("Invalid scan request: {0}")]
    InvalidRequest(String),
    #[error("Too many scans are already running; retry later")]
    Busy,
    #[error("Scan exceeded its time limit")]
    Timeout,
}

/// Upper bound for `sample_size`; larger requests are clamped.
pub const MAX_SAMPLE_SIZE: usize = 1000;
/// Maximum number of scans/schema reads running at the same time.
pub const MAX_CONCURRENT_SCANS: usize = 2;
/// Wall-clock limit for one scan or schema read.
pub const SCAN_TIMEOUT: Duration = Duration::from_secs(120);
/// Per-statement limit applied inside the scanner's transaction (milliseconds).
const STATEMENT_TIMEOUT_MS: u64 = 30_000;
/// Sampled text values are truncated to this many characters server-side.
pub const MAX_SAMPLE_VALUE_CHARS: usize = 4096;
/// PostgreSQL identifiers (schema, role, database names) are at most 63 bytes.
const MAX_NAME_BYTES: usize = 63;

/// Validate request fields before any permit is taken or connection is made.
pub fn validate_request(config: &ScanConfig) -> Result<(), ScanError> {
    for (label, value) in [
        ("username", &config.username),
        ("database", &config.database),
        ("schema", &config.schema),
    ] {
        if value.is_empty() || value.len() > MAX_NAME_BYTES || value.contains('\0') {
            return Err(ScanError::InvalidRequest(format!(
                "{label} must be 1-{MAX_NAME_BYTES} bytes and must not contain NUL"
            )));
        }
    }
    if config.password.contains('\0') {
        return Err(ScanError::InvalidRequest(
            "password must not contain NUL".to_string(),
        ));
    }
    Ok(())
}

/// Build the sampling query: only the given columns, truncated server-side.
pub fn build_sample_query(
    schema: &str,
    table: &str,
    columns: &[&str],
    limit: usize,
) -> Result<String, ScanError> {
    let select_list = columns
        .iter()
        .map(|c| {
            let q = quote_ident(c)?;
            Ok(format!("left({q}::text, {MAX_SAMPLE_VALUE_CHARS}) AS {q}"))
        })
        .collect::<Result<Vec<_>, ScanError>>()?
        .join(", ");
    Ok(format!(
        "SELECT {select_list} FROM {}.{} LIMIT {limit}",
        quote_ident(schema)?,
        quote_ident(table)?,
    ))
}

/// Aborts the spawned connection task when dropped.
struct ConnTask(tokio::task::JoinHandle<()>);

impl Drop for ConnTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Clamp a requested sample size into `1..=MAX_SAMPLE_SIZE`.
pub fn effective_sample_size(requested: usize) -> usize {
    requested.clamp(1, MAX_SAMPLE_SIZE)
}

/// Quote a PostgreSQL identifier (`"` doubled). NUL bytes and empty names are rejected.
pub fn quote_ident(name: &str) -> Result<String, ScanError> {
    if name.is_empty() || name.contains('\0') {
        return Err(ScanError::InvalidRequest(
            "identifier must be non-empty and must not contain NUL".to_string(),
        ));
    }
    Ok(format!("\"{}\"", name.replace('"', "\"\"")))
}

/// Build connection settings from structured fields. Nothing is parsed from a
/// string, so user-supplied credentials/database names cannot add hosts or options.
pub fn build_pg_config(host: &str, port: u16, config: &ScanConfig) -> tokio_postgres::Config {
    let mut c = tokio_postgres::Config::new();
    c.host(host)
        .port(port)
        .user(&config.username)
        .password(config.password.as_bytes())
        .dbname(&config.database)
        .ssl_mode(SslMode::Prefer)
        .connect_timeout(Duration::from_secs(10));
    c
}

/// Bounds how many scans run concurrently.
pub struct ScanLimiter {
    permits: Arc<Semaphore>,
}

impl ScanLimiter {
    pub fn new(max: usize) -> Self {
        Self {
            permits: Arc::new(Semaphore::new(max)),
        }
    }

    pub fn acquire(&self) -> Result<OwnedSemaphorePermit, ScanError> {
        self.permits
            .clone()
            .try_acquire_owned()
            .map_err(|_| ScanError::Busy)
    }
}

static SCAN_LIMITER: LazyLock<ScanLimiter> =
    LazyLock::new(|| ScanLimiter::new(MAX_CONCURRENT_SCANS));

/// Run `fut` while holding a scan permit and under a wall-clock limit.
pub async fn run_limited<T>(
    limiter: &ScanLimiter,
    timeout: Duration,
    fut: impl std::future::Future<Output = Result<T, ScanError>>,
) -> Result<T, ScanError> {
    let _permit = limiter.acquire()?;
    match tokio::time::timeout(timeout, fut).await {
        Ok(result) => result,
        Err(_) => Err(ScanError::Timeout),
    }
}

/// Configuration for database scanning
#[derive(Debug, Clone, Deserialize)]
pub struct ScanConfig {
    /// Database username
    pub username: String,
    /// Database password
    pub password: String,
    /// Database name to scan
    pub database: String,
    /// Maximum number of rows to sample per table (default: 100)
    #[serde(default = "default_sample_size")]
    pub sample_size: usize,
    /// Schema to scan (default: "public" for Postgres)
    #[serde(default = "default_schema")]
    pub schema: String,
    /// Tables to exclude from scanning
    #[serde(default)]
    pub exclude_tables: Vec<String>,
    /// Minimum confidence threshold (0.0 - 1.0)
    #[serde(default = "default_confidence_threshold")]
    pub confidence_threshold: f64,
}

fn default_sample_size() -> usize {
    100
}

fn default_schema() -> String {
    "public".to_string()
}

fn default_confidence_threshold() -> f64 {
    0.5
}

/// Represents column metadata from information_schema
#[derive(Debug, Clone, Serialize)]
pub struct ColumnInfo {
    pub table_name: String,
    pub column_name: String,
    pub data_type: String,
    pub is_nullable: bool,
    pub character_maximum_length: Option<i32>,
}

/// Represents a PII finding in the database
#[derive(Debug, Clone, Serialize)]
pub struct PiiFinding {
    pub table: String,
    pub column: String,
    pub pii_type: String,
    pub confidence: f64,
    pub sample: Option<String>,
    pub row_count: usize,
    pub match_count: usize,
    pub data_type: String,
}

/// Represents the complete scan result
#[derive(Debug, Clone, Serialize)]
pub struct ScanResult {
    pub status: String,
    pub tables_scanned: usize,
    pub columns_scanned: usize,
    pub findings: Vec<PiiFinding>,
    pub schema: String,
    pub database: String,
    pub scan_duration_ms: u64,
}

/// Represents schema information
#[derive(Debug, Clone, Serialize)]
pub struct SchemaInfo {
    pub database: String,
    pub schema: String,
    pub tables: Vec<TableInfo>,
}

/// Represents table information
#[derive(Debug, Clone, Serialize)]
pub struct TableInfo {
    pub name: String,
    pub columns: Vec<ColumnInfo>,
    pub row_count: Option<i64>,
}

/// Database scanner for PII detection
pub struct DbScanner {
    host: String,
    port: u16,
    protocol: DbProtocol,
    pii_scanner: PiiScanner,
}

impl DbScanner {
    /// Create a new database scanner
    pub fn new(host: String, port: u16, protocol: DbProtocol) -> Self {
        Self {
            host,
            port,
            protocol,
            pii_scanner: PiiScanner::new(),
        }
    }

    /// Scan the database for PII
    #[instrument(skip(self, config), fields(host = %self.host, port = %self.port, db = %config.database))]
    pub async fn scan(&self, config: &ScanConfig) -> Result<ScanResult, ScanError> {
        let start = std::time::Instant::now();

        if !Self::has_required_credentials(config) {
            return Err(ScanError::AuthRequired);
        }
        validate_request(config)?;

        match self.protocol {
            DbProtocol::Postgres => {
                run_limited(
                    &SCAN_LIMITER,
                    SCAN_TIMEOUT,
                    self.scan_postgres(config, start),
                )
                .await
            }
            DbProtocol::MySql => {
                // MySQL support coming in future
                Err(ScanError::UnsupportedProtocol(DbProtocol::MySql))
            }
        }
    }

    /// Get schema information from the database
    #[instrument(skip(self, config), fields(host = %self.host, port = %self.port, db = %config.database))]
    pub async fn get_schema(&self, config: &ScanConfig) -> Result<SchemaInfo, ScanError> {
        if !Self::has_required_credentials(config) {
            return Err(ScanError::AuthRequired);
        }
        validate_request(config)?;

        match self.protocol {
            DbProtocol::Postgres => {
                run_limited(
                    &SCAN_LIMITER,
                    SCAN_TIMEOUT,
                    self.get_postgres_schema(config),
                )
                .await
            }
            DbProtocol::MySql => Err(ScanError::UnsupportedProtocol(DbProtocol::MySql)),
        }
    }

    fn has_required_credentials(config: &ScanConfig) -> bool {
        !config.username.trim().is_empty() && !config.password.trim().is_empty()
    }

    /// Scan PostgreSQL database for PII
    async fn scan_postgres(
        &self,
        config: &ScanConfig,
        start: std::time::Instant,
    ) -> Result<ScanResult, ScanError> {
        let (client, conn) = self.connect_postgres(config).await?;

        // Get all columns from information_schema
        let columns = self.get_postgres_columns(&client, &config.schema).await?;
        info!(
            "Found {} columns in schema '{}'",
            columns.len(),
            config.schema
        );

        // Group columns by table
        let mut tables: HashMap<String, Vec<ColumnInfo>> = HashMap::new();
        for col in &columns {
            tables
                .entry(col.table_name.clone())
                .or_default()
                .push(col.clone());
        }

        // Filter out excluded tables
        let tables: HashMap<String, Vec<ColumnInfo>> = tables
            .into_iter()
            .filter(|(name, _)| !config.exclude_tables.contains(name))
            .collect();

        info!(
            "Scanning {} tables (excluding {:?})",
            tables.len(),
            config.exclude_tables
        );

        let mut findings = Vec::new();
        let mut columns_scanned = 0;

        for (table_name, table_columns) in &tables {
            // Sample data from this table
            let scannable: Vec<&str> = table_columns
                .iter()
                .filter(|c| self.is_scannable_type(&c.data_type))
                .map(|c| c.column_name.as_str())
                .collect();
            let sample_data = if scannable.is_empty() {
                Vec::new()
            } else {
                Self::begin_read_only(&client)
                    .await
                    .map_err(|e| ScanError::QueryFailed(e.to_string()))?;
                self.sample_postgres_table(
                    &client,
                    &config.schema,
                    table_name,
                    &scannable,
                    effective_sample_size(config.sample_size),
                )
                .await?
            };

            for col in table_columns {
                columns_scanned += 1;

                // Skip non-string columns (unlikely to contain PII patterns)
                if !self.is_scannable_type(&col.data_type) {
                    debug!(
                        "Skipping column {}.{} (type: {})",
                        table_name, col.column_name, col.data_type
                    );
                    continue;
                }

                // Check column name heuristics first
                let name_pii_type = self.check_column_name_heuristics(&col.column_name);

                // Sample column values and scan for PII
                let (match_count, detected_type, sample_value) =
                    self.scan_column_values(&sample_data, &col.column_name);

                let row_count = sample_data.len();
                let confidence = if row_count > 0 {
                    match_count as f64 / row_count as f64
                } else {
                    0.0
                };

                // Combine column name heuristics with data scanning
                let (final_type, final_confidence) = if let Some(name_type) = name_pii_type {
                    // Boost confidence if column name suggests PII
                    if let Some(data_type) = detected_type {
                        if name_type == data_type {
                            // Both agree - high confidence
                            (Some(data_type), (confidence + 0.3).min(1.0))
                        } else {
                            // Conflict - trust data over name but lower confidence
                            (Some(data_type), confidence * 0.8)
                        }
                    } else if confidence < config.confidence_threshold {
                        // Name suggests PII but no data matches - medium confidence
                        (Some(name_type), 0.6)
                    } else {
                        (detected_type, confidence)
                    }
                } else {
                    (detected_type, confidence)
                };

                if let Some(pii_type) = final_type
                    && final_confidence >= config.confidence_threshold
                {
                    findings.push(PiiFinding {
                        table: table_name.clone(),
                        column: col.column_name.clone(),
                        pii_type: format!("{:?}", pii_type),
                        confidence: (final_confidence * 100.0).round() / 100.0,
                        sample: sample_value.map(|s| self.mask_sample(&s)),
                        row_count,
                        match_count,
                        data_type: col.data_type.clone(),
                    });
                }
            }
        }

        Self::finish(client, conn).await;
        let duration = start.elapsed();

        Ok(ScanResult {
            status: "completed".to_string(),
            tables_scanned: tables.len(),
            columns_scanned,
            findings,
            schema: config.schema.clone(),
            database: config.database.clone(),
            scan_duration_ms: duration.as_millis() as u64,
        })
    }

    /// Connect to PostgreSQL database
    async fn connect_postgres(&self, config: &ScanConfig) -> Result<(Client, ConnTask), ScanError> {
        debug!(
            "Connecting to PostgreSQL: host={}, port={}, db={}",
            self.host, self.port, config.database
        );

        let pg_config = build_pg_config(&self.host, self.port, config);
        let (client, connection) = pg_config.connect(NoTls).await.map_err(|e| {
            warn!("PostgreSQL connection failed: {}", e);
            ScanError::ConnectionFailed(format!("{}", e))
        })?;

        // Spawn connection handler; aborted when the guard is dropped.
        let conn_task = ConnTask(tokio::spawn(async move {
            if let Err(e) = connection.await {
                warn!("PostgreSQL connection error: {}", e);
            }
        }));

        // Work runs in short read-only transactions with a statement timeout.
        // SET LOCAL ends with the transaction, so nothing leaks into pooled sessions.
        Self::begin_read_only(&client)
            .await
            .map_err(|e| ScanError::ConnectionFailed(format!("session setup failed: {e}")))?;

        info!(
            "Connected to PostgreSQL at {}:{}/{}",
            self.host, self.port, config.database
        );
        Ok((client, conn_task))
    }

    /// Start a fresh read-only transaction (ending any previous one first, which also
    /// recovers from an aborted transaction and releases table locks held so far).
    async fn begin_read_only(client: &Client) -> Result<(), tokio_postgres::Error> {
        client
            .batch_execute(&format!(
                "ROLLBACK; BEGIN READ ONLY; SET LOCAL statement_timeout = {STATEMENT_TIMEOUT_MS}"
            ))
            .await
    }

    /// End the current transaction and close the connection in order (client first,
    /// so the driver sends Terminate before the connection task is aborted).
    async fn finish(client: Client, conn: ConnTask) {
        let _ = client.batch_execute("ROLLBACK").await;
        drop(client);
        drop(conn);
    }

    /// Get column information from PostgreSQL information_schema
    async fn get_postgres_columns(
        &self,
        client: &Client,
        schema: &str,
    ) -> Result<Vec<ColumnInfo>, ScanError> {
        let query = r#"
            SELECT 
                table_name,
                column_name,
                data_type,
                is_nullable,
                character_maximum_length
            FROM information_schema.columns
            WHERE table_schema = $1
            AND table_name NOT LIKE 'pg_%'
            AND table_name NOT LIKE 'sql_%'
            ORDER BY table_name, ordinal_position
        "#;

        let rows = client
            .query(query, &[&schema])
            .await
            .map_err(|e| ScanError::QueryFailed(e.to_string()))?;

        let columns = rows
            .iter()
            .map(|row| ColumnInfo {
                table_name: row.get("table_name"),
                column_name: row.get("column_name"),
                data_type: row.get("data_type"),
                is_nullable: row.get::<_, String>("is_nullable") == "YES",
                character_maximum_length: row.get("character_maximum_length"),
            })
            .collect();

        Ok(columns)
    }

    /// Get PostgreSQL schema information
    async fn get_postgres_schema(&self, config: &ScanConfig) -> Result<SchemaInfo, ScanError> {
        let (client, conn) = self.connect_postgres(config).await?;
        let columns = self.get_postgres_columns(&client, &config.schema).await?;

        // Group by table
        let mut table_map: HashMap<String, Vec<ColumnInfo>> = HashMap::new();
        for col in columns {
            table_map
                .entry(col.table_name.clone())
                .or_default()
                .push(col);
        }

        // Get row counts for each table
        let mut tables = Vec::new();
        for (table_name, cols) in table_map {
            if config.exclude_tables.contains(&table_name) {
                continue;
            }

            // A failed count must not poison the next table: start a fresh transaction.
            let _ = Self::begin_read_only(&client).await;
            let row_count = match self
                .get_table_row_count(&client, &config.schema, &table_name)
                .await
            {
                Ok(n) => Some(n),
                Err(e) => {
                    warn!("Row count for {} failed: {}", table_name, e);
                    None
                }
            };

            tables.push(TableInfo {
                name: table_name,
                columns: cols,
                row_count,
            });
        }

        // Sort tables by name
        tables.sort_by(|a, b| a.name.cmp(&b.name));
        Self::finish(client, conn).await;

        Ok(SchemaInfo {
            database: config.database.clone(),
            schema: config.schema.clone(),
            tables,
        })
    }

    /// Get row count for a table
    async fn get_table_row_count(
        &self,
        client: &Client,
        schema: &str,
        table: &str,
    ) -> Result<i64, ScanError> {
        // Use pg_stat_user_tables for approximate count (faster than COUNT(*))
        let query = r#"
            SELECT n_live_tup::bigint as count
            FROM pg_stat_user_tables
            WHERE schemaname = $1 AND relname = $2
        "#;

        let rows = client
            .query(query, &[&schema, &table])
            .await
            .map_err(|e| ScanError::QueryFailed(e.to_string()))?;

        if let Some(row) = rows.first() {
            Ok(row.get("count"))
        } else {
            Ok(0)
        }
    }

    /// Sample data from a PostgreSQL table (only the given text columns)
    async fn sample_postgres_table(
        &self,
        client: &Client,
        schema: &str,
        table: &str,
        columns: &[&str],
        limit: usize,
    ) -> Result<Vec<HashMap<String, Option<String>>>, ScanError> {
        let query = build_sample_query(schema, table, columns, limit)?;

        let rows = client.query(&query, &[]).await.map_err(|e| {
            ScanError::QueryFailed(format!("Failed to sample {}.{}: {}", schema, table, e))
        })?;

        let result: Vec<HashMap<String, Option<String>>> = rows
            .iter()
            .map(|row| {
                row.columns()
                    .iter()
                    .enumerate()
                    .map(|(idx, col)| {
                        (
                            col.name().to_string(),
                            row.try_get::<_, Option<String>>(idx).ok().flatten(),
                        )
                    })
                    .collect()
            })
            .collect();

        debug!("Sampled {} rows from {}.{}", result.len(), schema, table);
        Ok(result)
    }

    /// Check if a data type is scannable for PII
    fn is_scannable_type(&self, data_type: &str) -> bool {
        matches!(
            data_type.to_lowercase().as_str(),
            "character varying"
                | "varchar"
                | "text"
                | "character"
                | "char"
                | "name"
                | "citext"
                | "bpchar"
        )
    }

    /// Check column name for PII heuristics
    fn check_column_name_heuristics(&self, column_name: &str) -> Option<PiiType> {
        let name_lower = column_name.to_lowercase();

        // Email patterns
        if name_lower.contains("email") || name_lower.contains("e_mail") || name_lower == "mail" {
            return Some(PiiType::Email);
        }

        // Phone patterns
        if name_lower.contains("phone")
            || name_lower.contains("mobile")
            || name_lower.contains("cell")
            || name_lower.contains("tel")
            || name_lower == "fax"
        {
            return Some(PiiType::Phone);
        }

        // SSN patterns
        if name_lower.contains("ssn")
            || name_lower.contains("social_security")
            || name_lower.contains("socialsecurity")
            || name_lower == "sin" // Canadian Social Insurance Number
            || name_lower == "national_id"
        {
            return Some(PiiType::Ssn);
        }

        // Credit card patterns
        if name_lower.contains("credit_card")
            || name_lower.contains("creditcard")
            || name_lower.contains("card_number")
            || name_lower.contains("cardnumber")
            || name_lower == "cc_num"
            || name_lower == "pan"
        // Primary Account Number
        {
            return Some(PiiType::CreditCard);
        }

        // IP address patterns
        if name_lower.contains("ip_address")
            || name_lower.contains("ipaddress")
            || name_lower == "ip"
            || name_lower == "client_ip"
            || name_lower == "remote_addr"
        {
            return Some(PiiType::IpAddress);
        }

        // Date of birth patterns
        if name_lower.contains("birth")
            || name_lower == "dob"
            || name_lower == "birthdate"
            || name_lower == "date_of_birth"
        {
            return Some(PiiType::DateOfBirth);
        }

        // Passport patterns
        if name_lower.contains("passport") {
            return Some(PiiType::Passport);
        }

        None
    }

    /// Scan column values for PII patterns
    fn scan_column_values(
        &self,
        sample_data: &[HashMap<String, Option<String>>],
        column_name: &str,
    ) -> (usize, Option<PiiType>, Option<String>) {
        let mut match_count = 0;
        let mut detected_type: Option<PiiType> = None;
        let mut sample_value: Option<String> = None;
        let mut type_counts: HashMap<PiiType, usize> = HashMap::new();

        for row in sample_data {
            if let Some(Some(value)) = row.get(column_name) {
                let trimmed = value.trim();
                if trimmed.is_empty() {
                    continue;
                }

                if let Some(pii_type) = self.pii_scanner.scan(trimmed) {
                    match_count += 1;
                    *type_counts.entry(pii_type.clone()).or_insert(0) += 1;

                    if sample_value.is_none() {
                        sample_value = Some(value.clone());
                    }
                }
            }
        }

        // Determine the most common PII type detected
        if let Some((most_common_type, _)) = type_counts.into_iter().max_by_key(|(_, count)| *count)
        {
            detected_type = Some(most_common_type);
        }

        (match_count, detected_type, sample_value)
    }

    /// Mask a sample value for display (don't expose full PII).
    /// Works on characters, never on byte offsets, so multibyte values are safe.
    fn mask_sample(&self, value: &str) -> String {
        let chars: Vec<char> = value.chars().collect();
        let len = chars.len();
        let keep = match len {
            0..=4 => return "*".repeat(len),
            5..=8 => 2,
            _ => 3,
        };
        let head: String = chars[..keep].iter().collect();
        let tail: String = chars[len - keep..].iter().collect();
        format!("{head}***{tail}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_column_name_heuristics() {
        let scanner = DbScanner::new("localhost".to_string(), 5432, DbProtocol::Postgres);

        assert_eq!(
            scanner.check_column_name_heuristics("email"),
            Some(PiiType::Email)
        );
        assert_eq!(
            scanner.check_column_name_heuristics("user_email"),
            Some(PiiType::Email)
        );
        assert_eq!(
            scanner.check_column_name_heuristics("phone_number"),
            Some(PiiType::Phone)
        );
        assert_eq!(
            scanner.check_column_name_heuristics("mobile"),
            Some(PiiType::Phone)
        );
        assert_eq!(
            scanner.check_column_name_heuristics("ssn"),
            Some(PiiType::Ssn)
        );
        assert_eq!(
            scanner.check_column_name_heuristics("credit_card_number"),
            Some(PiiType::CreditCard)
        );
        assert_eq!(
            scanner.check_column_name_heuristics("cc_num"),
            Some(PiiType::CreditCard)
        );
        assert_eq!(
            scanner.check_column_name_heuristics("ip_address"),
            Some(PiiType::IpAddress)
        );
        assert_eq!(
            scanner.check_column_name_heuristics("dob"),
            Some(PiiType::DateOfBirth)
        );
        assert_eq!(
            scanner.check_column_name_heuristics("passport_number"),
            Some(PiiType::Passport)
        );
        assert_eq!(scanner.check_column_name_heuristics("username"), None);
        assert_eq!(scanner.check_column_name_heuristics("created_at"), None);
    }

    #[test]
    fn test_is_scannable_type() {
        let scanner = DbScanner::new("localhost".to_string(), 5432, DbProtocol::Postgres);

        assert!(scanner.is_scannable_type("character varying"));
        assert!(scanner.is_scannable_type("varchar"));
        assert!(scanner.is_scannable_type("text"));
        assert!(scanner.is_scannable_type("character"));
        assert!(!scanner.is_scannable_type("integer"));
        assert!(!scanner.is_scannable_type("boolean"));
        assert!(!scanner.is_scannable_type("timestamp"));
    }

    #[test]
    fn test_mask_sample() {
        let scanner = DbScanner::new("localhost".to_string(), 5432, DbProtocol::Postgres);

        assert_eq!(scanner.mask_sample("abc"), "***");
        assert_eq!(scanner.mask_sample("abcd"), "****");
        assert_eq!(scanner.mask_sample("abcdefgh"), "ab***gh");
        assert_eq!(scanner.mask_sample("test@example.com"), "tes***com");
        assert_eq!(scanner.mask_sample("123-45-6789"), "123***789");
    }

    fn cfg(user: &str, pass: &str, db: &str) -> ScanConfig {
        ScanConfig {
            username: user.to_string(),
            password: pass.to_string(),
            database: db.to_string(),
            sample_size: 100,
            schema: "public".to_string(),
            exclude_tables: vec![],
            confidence_threshold: 0.5,
        }
    }

    #[test]
    fn config_builder_keeps_injected_fields_verbatim() {
        let c = build_pg_config(
            "db.internal",
            5432,
            &cfg("a password=b", "p w'd\\", "db host=evil.example port=1"),
        );
        assert_eq!(
            c.get_hosts(),
            &[tokio_postgres::config::Host::Tcp("db.internal".to_string())]
        );
        assert_eq!(c.get_ports(), &[5432]);
        assert_eq!(c.get_user(), Some("a password=b"));
        assert_eq!(c.get_password(), Some("p w'd\\".as_bytes()));
        assert_eq!(c.get_dbname(), Some("db host=evil.example port=1"));
    }

    #[test]
    fn quote_ident_escapes_quotes() {
        assert_eq!(quote_ident("users").unwrap(), "\"users\"");
        assert_eq!(quote_ident("a\"b").unwrap(), "\"a\"\"b\"");
        assert_eq!(
            quote_ident("x\"; DROP TABLE t; --").unwrap(),
            "\"x\"\"; DROP TABLE t; --\""
        );
        assert_eq!(quote_ident("tablo_ü😀").unwrap(), "\"tablo_ü😀\"");
    }

    #[test]
    fn quote_ident_rejects_nul_and_empty() {
        assert!(matches!(
            quote_ident("a\0b"),
            Err(ScanError::InvalidRequest(_))
        ));
        assert!(matches!(quote_ident(""), Err(ScanError::InvalidRequest(_))));
    }

    #[test]
    fn sample_size_is_clamped() {
        assert_eq!(effective_sample_size(0), 1);
        assert_eq!(effective_sample_size(1), 1);
        assert_eq!(effective_sample_size(100), 100);
        assert_eq!(effective_sample_size(5000), MAX_SAMPLE_SIZE);
        assert_eq!(effective_sample_size(usize::MAX), MAX_SAMPLE_SIZE);
    }

    #[test]
    fn mask_sample_handles_multibyte() {
        let scanner = DbScanner::new("localhost".to_string(), 5432, DbProtocol::Postgres);
        // Each of these used to slice inside a UTF-8 code point and panic.
        assert_eq!(scanner.mask_sample("日本"), "**");
        assert_eq!(scanner.mask_sample("日本語テスト"), "日本***スト");
        assert_eq!(scanner.mask_sample("éééééééééé"), "ééé***ééé");
        assert_eq!(scanner.mask_sample("😀😀😀😀😀😀😀😀😀"), "😀😀😀***😀😀😀");
        assert_eq!(scanner.mask_sample(""), "");
    }

    #[test]
    fn sample_query_quotes_everything_and_truncates_values() {
        let q = build_sample_query("pub\"lic", "we\"ird;t", &["em\"ail", "n"], 50).unwrap();
        assert_eq!(
            q,
            format!(
                "SELECT left(\"em\"\"ail\"::text, {MAX_SAMPLE_VALUE_CHARS}) AS \"em\"\"ail\", \
                 left(\"n\"::text, {MAX_SAMPLE_VALUE_CHARS}) AS \"n\" \
                 FROM \"pub\"\"lic\".\"we\"\"ird;t\" LIMIT 50"
            )
        );
        assert!(build_sample_query("public", "t", &["a\0"], 1).is_err());
    }

    #[test]
    fn request_validation_rejects_bad_names() {
        assert!(validate_request(&cfg("u", "p", "db")).is_ok());
        let mut c = cfg("u", "p", "db");
        c.schema = String::new();
        assert!(matches!(
            validate_request(&c),
            Err(ScanError::InvalidRequest(_))
        ));
        c.schema = "a\0b".into();
        assert!(matches!(
            validate_request(&c),
            Err(ScanError::InvalidRequest(_))
        ));
        c.schema = "s".repeat(64);
        assert!(matches!(
            validate_request(&c),
            Err(ScanError::InvalidRequest(_))
        ));
        c.schema = "s".repeat(63);
        assert!(validate_request(&c).is_ok());
        assert!(matches!(
            validate_request(&cfg("u\0", "p", "db")),
            Err(ScanError::InvalidRequest(_))
        ));
        assert!(matches!(
            validate_request(&cfg("u", "p\0", "db")),
            Err(ScanError::InvalidRequest(_))
        ));
        assert!(matches!(
            validate_request(&cfg("u", "p", "d".repeat(64).as_str())),
            Err(ScanError::InvalidRequest(_))
        ));
    }

    #[tokio::test]
    async fn scan_rejects_invalid_request_before_connecting() {
        let scanner = DbScanner::new("127.0.0.1".to_string(), 1, DbProtocol::Postgres);
        let mut c = cfg("u", "p", "db");
        c.schema = "a\0b".into();
        assert!(matches!(
            scanner.scan(&c).await,
            Err(ScanError::InvalidRequest(_))
        ));
        assert!(matches!(
            scanner.get_schema(&c).await,
            Err(ScanError::InvalidRequest(_))
        ));
    }

    #[tokio::test]
    async fn scan_permits_are_limited_and_released() {
        let limiter = ScanLimiter::new(2);
        let a = limiter.acquire().unwrap();
        let _b = limiter.acquire().unwrap();
        assert!(matches!(limiter.acquire(), Err(ScanError::Busy)));
        drop(a);
        assert!(limiter.acquire().is_ok());
    }

    #[tokio::test]
    async fn with_limits_times_out_and_releases_permit() {
        let limiter = ScanLimiter::new(1);
        let res: Result<(), ScanError> = run_limited(
            &limiter,
            std::time::Duration::from_millis(50),
            std::future::pending(),
        )
        .await;
        assert!(matches!(res, Err(ScanError::Timeout)));
        assert!(limiter.acquire().is_ok(), "permit must be released");
    }

    #[tokio::test]
    async fn with_limits_returns_busy_without_running_future() {
        let limiter = ScanLimiter::new(1);
        let _held = limiter.acquire().unwrap();
        let res: Result<(), ScanError> =
            run_limited(&limiter, std::time::Duration::from_secs(5), async {
                panic!("must not run")
            })
            .await;
        assert!(matches!(res, Err(ScanError::Busy)));
    }
}
