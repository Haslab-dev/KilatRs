//! KilatDB: Multi-dialect SQL query builder, async backend trait, in-memory SQL engine,
//! transactions/savepoints, migrations, slow-query logging, and `SqlStore`.

use crate::response::KilatError;
use crate::store::{Store, StoreError, StoreFuture};
use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Boxed future type used by async database operations.
pub type DbFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Slow-query callback invoked when a query exceeds the configured threshold.
pub type SlowQueryHook = Arc<dyn Fn(&str, Duration) + Send + Sync>;

/// Supported SQL dialects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dialect {
    Sqlite,
    Postgres,
    MySql,
}

impl Dialect {
    /// Format a 1-based parameter placeholder (`$1` for Postgres, `?` for SQLite/MySQL).
    pub fn placeholder(&self, index_1_based: usize) -> String {
        match self {
            Dialect::Postgres => format!("${index_1_based}"),
            Dialect::Sqlite | Dialect::MySql => "?".to_string(),
        }
    }

    /// Quote a SQL identifier (table or column name) safely for this dialect.
    pub fn quote_ident(&self, ident: &str) -> String {
        if ident == "*" {
            return "*".to_string();
        }
        if let Some((table, col)) = ident.split_once('.') {
            return format!("{}.{}", self.quote_ident(table), self.quote_ident(col));
        }
        match self {
            Dialect::Sqlite | Dialect::Postgres => {
                format!("\"{}\"", ident.replace('"', "\"\""))
            }
            Dialect::MySql => format!("`{}`", ident.replace('`', "``")),
        }
    }

    /// Generate an upsert SQL statement for the given table, columns, and conflict keys.
    pub fn build_upsert(
        &self,
        table: &str,
        columns: &[&str],
        conflict_cols: &[&str],
        start_param: usize,
    ) -> String {
        let q_table = self.quote_ident(table);
        let q_cols: Vec<String> = columns.iter().map(|c| self.quote_ident(c)).collect();
        let placeholders: Vec<String> = (0..columns.len())
            .map(|i| self.placeholder(start_param + i))
            .collect();

        let update_cols: Vec<&str> = columns
            .iter()
            .copied()
            .filter(|c| !conflict_cols.contains(c))
            .collect();

        let mut sql = format!(
            "INSERT INTO {q_table} ({}) VALUES ({})",
            q_cols.join(", "),
            placeholders.join(", ")
        );

        match self {
            Dialect::Sqlite | Dialect::Postgres => {
                let q_conflict: Vec<String> =
                    conflict_cols.iter().map(|c| self.quote_ident(c)).collect();
                sql.push_str(&format!(" ON CONFLICT ({})", q_conflict.join(", ")));
                if update_cols.is_empty() {
                    sql.push_str(" DO NOTHING");
                } else {
                    let sets: Vec<String> = update_cols
                        .iter()
                        .map(|c| {
                            let qc = self.quote_ident(c);
                            format!("{qc} = excluded.{qc}")
                        })
                        .collect();
                    sql.push_str(&format!(" DO UPDATE SET {}", sets.join(", ")));
                }
            }
            Dialect::MySql => {
                if !update_cols.is_empty() {
                    let sets: Vec<String> = update_cols
                        .iter()
                        .map(|c| {
                            let qc = self.quote_ident(c);
                            format!("{qc} = VALUES({qc})")
                        })
                        .collect();
                    sql.push_str(&format!(" ON DUPLICATE KEY UPDATE {}", sets.join(", ")));
                }
            }
        }
        sql
    }
}

/// Database error type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbError(pub String);

impl fmt::Display for DbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for DbError {}

impl From<DbError> for KilatError {
    fn from(err: DbError) -> Self {
        KilatError::internal(err.0)
    }
}

/// Typed SQL parameter / column value.
#[derive(Debug, Clone, PartialEq)]
pub enum SqlValue {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Text(String),
    Blob(Vec<u8>),
}

impl From<i64> for SqlValue {
    fn from(v: i64) -> Self {
        SqlValue::Int(v)
    }
}
impl From<i32> for SqlValue {
    fn from(v: i32) -> Self {
        SqlValue::Int(v as i64)
    }
}
impl From<f64> for SqlValue {
    fn from(v: f64) -> Self {
        SqlValue::Float(v)
    }
}
impl From<bool> for SqlValue {
    fn from(v: bool) -> Self {
        SqlValue::Bool(v)
    }
}
impl From<&str> for SqlValue {
    fn from(v: &str) -> Self {
        SqlValue::Text(v.to_string())
    }
}
impl From<String> for SqlValue {
    fn from(v: String) -> Self {
        SqlValue::Text(v)
    }
}
impl From<Vec<u8>> for SqlValue {
    fn from(v: Vec<u8>) -> Self {
        SqlValue::Blob(v)
    }
}

/// A single row returned by [`DbBackend::query`].
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SqlRow {
    pub columns: Vec<(String, SqlValue)>,
}

impl SqlRow {
    pub fn new(columns: Vec<(String, SqlValue)>) -> Self {
        Self { columns }
    }

    pub fn get(&self, col: &str) -> Option<&SqlValue> {
        self.columns
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(col))
            .map(|(_, v)| v)
    }

    pub fn get_str(&self, col: &str) -> Option<&str> {
        match self.get(col) {
            Some(SqlValue::Text(s)) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn get_i64(&self, col: &str) -> Option<i64> {
        match self.get(col) {
            Some(SqlValue::Int(n)) => Some(*n),
            _ => None,
        }
    }

    pub fn get_bool(&self, col: &str) -> Option<bool> {
        match self.get(col) {
            Some(SqlValue::Bool(b)) => Some(*b),
            Some(SqlValue::Int(n)) => Some(*n != 0),
            _ => None,
        }
    }

    pub fn get_blob(&self, col: &str) -> Option<&[u8]> {
        match self.get(col) {
            Some(SqlValue::Blob(b)) => Some(b.as_slice()),
            _ => None,
        }
    }
}

/// Sort direction for `ORDER BY`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Order {
    Asc,
    Desc,
}

impl Order {
    fn as_sql(&self) -> &'static str {
        match self {
            Order::Asc => "ASC",
            Order::Desc => "DESC",
        }
    }
}

/// SQL join type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JoinKind {
    Inner,
    Left,
}

impl JoinKind {
    fn as_sql(&self) -> &'static str {
        match self {
            JoinKind::Inner => "INNER JOIN",
            JoinKind::Left => "LEFT JOIN",
        }
    }
}

#[derive(Debug, Clone)]
enum QueryKind {
    Select,
    Insert,
    Upsert,
    Update,
    Delete,
    SoftDelete,
}

#[derive(Debug, Clone)]
struct JoinClause {
    kind: JoinKind,
    table: String,
    left_col: String,
    right_col: String,
}

/// Fluent, dialect-aware SQL query builder.
#[derive(Debug, Clone)]
pub struct QueryBuilder {
    kind: QueryKind,
    table: String,
    select_cols: Vec<String>,
    joins: Vec<JoinClause>,
    wheres: Vec<(String, &'static str, SqlValue)>,
    orders: Vec<(String, Order)>,
    limit: Option<usize>,
    offset: Option<usize>,
    cursor: Option<(String, SqlValue)>,
    values: Vec<(String, SqlValue)>,
    conflict_cols: Vec<String>,
    soft_delete_col: Option<String>,
    soft_delete_val: Option<SqlValue>,
}

impl QueryBuilder {
    /// Start a `SELECT` query with the given column list.
    pub fn select(cols: &[&str]) -> Self {
        Self {
            kind: QueryKind::Select,
            table: String::new(),
            select_cols: cols.iter().map(|s| (*s).to_string()).collect(),
            joins: Vec::new(),
            wheres: Vec::new(),
            orders: Vec::new(),
            limit: None,
            offset: None,
            cursor: None,
            values: Vec::new(),
            conflict_cols: Vec::new(),
            soft_delete_col: None,
            soft_delete_val: None,
        }
    }

    /// Start an `INSERT` query for `table` with `(column, value)` pairs.
    pub fn insert(table: &str, values: &[(&str, SqlValue)]) -> Self {
        let mut qb = Self::select(&[]);
        qb.kind = QueryKind::Insert;
        qb.table = table.to_string();
        qb.values = values
            .iter()
            .map(|(k, v)| ((*k).to_string(), v.clone()))
            .collect();
        qb
    }

    /// Start an `UPSERT` query for `table` with `(column, value)` pairs and `conflict_cols`.
    pub fn upsert(table: &str, values: &[(&str, SqlValue)], conflict_cols: &[&str]) -> Self {
        let mut qb = Self::insert(table, values);
        qb.kind = QueryKind::Upsert;
        qb.conflict_cols = conflict_cols.iter().map(|s| (*s).to_string()).collect();
        qb
    }

    /// Start an `UPDATE` query for `table` setting `(column, value)` pairs.
    pub fn update(table: &str, values: &[(&str, SqlValue)]) -> Self {
        let mut qb = Self::insert(table, values);
        qb.kind = QueryKind::Update;
        qb
    }

    /// Start a `DELETE` query for `table`.
    pub fn delete(table: &str) -> Self {
        let mut qb = Self::select(&[]);
        qb.kind = QueryKind::Delete;
        qb.table = table.to_string();
        qb
    }

    /// Start a soft-delete (`UPDATE table SET <col> = <now_unix>`) query.
    pub fn soft_delete(table: &str, deleted_at_col: &str) -> Self {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        let mut qb = Self::select(&[]);
        qb.kind = QueryKind::SoftDelete;
        qb.table = table.to_string();
        qb.soft_delete_col = Some(deleted_at_col.to_string());
        qb.soft_delete_val = Some(SqlValue::Int(now));
        qb
    }

    /// Set the `FROM` table.
    pub fn from(mut self, table: &str) -> Self {
        self.table = table.to_string();
        self
    }

    /// Add an `EQUAL` predicate (`WHERE col = $n`).
    pub fn where_eq(mut self, col: &str, val: impl Into<SqlValue>) -> Self {
        self.wheres.push((col.to_string(), "=", val.into()));
        self
    }

    /// Add a `JOIN` clause (`INNER JOIN` or `LEFT JOIN`).
    pub fn join(mut self, kind: JoinKind, table: &str, left_col: &str, right_col: &str) -> Self {
        self.joins.push(JoinClause {
            kind,
            table: table.to_string(),
            left_col: left_col.to_string(),
            right_col: right_col.to_string(),
        });
        self
    }

    /// Add an `ORDER BY` clause.
    pub fn order_by(mut self, col: &str, order: Order) -> Self {
        self.orders.push((col.to_string(), order));
        self
    }

    /// Set `LIMIT`.
    pub fn limit(mut self, n: usize) -> Self {
        self.limit = Some(n);
        self
    }

    /// Set `OFFSET`.
    pub fn offset(mut self, n: usize) -> Self {
        self.offset = Some(n);
        self
    }

    /// Add keyset cursor pagination (`WHERE col > $n` and `ORDER BY col ASC` if not already ordered).
    pub fn cursor_after(mut self, col: &str, after: impl Into<SqlValue>) -> Self {
        self.cursor = Some((col.to_string(), after.into()));
        self
    }

    /// Build the SQL string and ordered parameter list for `dialect`.
    pub fn build(&self, dialect: Dialect) -> (String, Vec<SqlValue>) {
        let mut params = Vec::new();
        let q_table = dialect.quote_ident(&self.table);

        match self.kind {
            QueryKind::Select => {
                let cols = if self.select_cols.is_empty() {
                    "*".to_string()
                } else {
                    self.select_cols
                        .iter()
                        .map(|c| dialect.quote_ident(c))
                        .collect::<Vec<_>>()
                        .join(", ")
                };
                let mut sql = format!("SELECT {cols} FROM {q_table}");

                for j in &self.joins {
                    sql.push_str(&format!(
                        " {} {} ON {} = {}",
                        j.kind.as_sql(),
                        dialect.quote_ident(&j.table),
                        dialect.quote_ident(&j.left_col),
                        dialect.quote_ident(&j.right_col)
                    ));
                }

                self.append_where_clause(&mut sql, &mut params, dialect);

                let mut orders = self.orders.clone();
                if let Some((ref cur_col, _)) = self.cursor {
                    if !orders.iter().any(|(c, _)| c == cur_col) {
                        orders.push((cur_col.clone(), Order::Asc));
                    }
                }
                if !orders.is_empty() {
                    let order_parts: Vec<String> = orders
                        .iter()
                        .map(|(c, o)| format!("{} {}", dialect.quote_ident(c), o.as_sql()))
                        .collect();
                    sql.push_str(&format!(" ORDER BY {}", order_parts.join(", ")));
                }
                if let Some(limit) = self.limit {
                    sql.push_str(&format!(" LIMIT {limit}"));
                }
                if let Some(offset) = self.offset {
                    sql.push_str(&format!(" OFFSET {offset}"));
                }
                (sql, params)
            }
            QueryKind::Insert => {
                let q_cols: Vec<String> = self
                    .values
                    .iter()
                    .map(|(c, _)| dialect.quote_ident(c))
                    .collect();
                let mut ph = Vec::with_capacity(self.values.len());
                for (_, v) in &self.values {
                    params.push(v.clone());
                    ph.push(dialect.placeholder(params.len()));
                }
                let sql = format!(
                    "INSERT INTO {q_table} ({}) VALUES ({})",
                    q_cols.join(", "),
                    ph.join(", ")
                );
                (sql, params)
            }
            QueryKind::Upsert => {
                let cols: Vec<&str> = self.values.iter().map(|(c, _)| c.as_str()).collect();
                let conflict: Vec<&str> = self.conflict_cols.iter().map(|s| s.as_str()).collect();
                for (_, v) in &self.values {
                    params.push(v.clone());
                }
                let sql = dialect.build_upsert(&self.table, &cols, &conflict, 1);
                (sql, params)
            }
            QueryKind::Update => {
                let mut sets = Vec::with_capacity(self.values.len());
                for (c, v) in &self.values {
                    params.push(v.clone());
                    sets.push(format!(
                        "{} = {}",
                        dialect.quote_ident(c),
                        dialect.placeholder(params.len())
                    ));
                }
                let mut sql = format!("UPDATE {q_table} SET {}", sets.join(", "));
                self.append_where_clause(&mut sql, &mut params, dialect);
                (sql, params)
            }
            QueryKind::Delete => {
                let mut sql = format!("DELETE FROM {q_table}");
                self.append_where_clause(&mut sql, &mut params, dialect);
                (sql, params)
            }
            QueryKind::SoftDelete => {
                let col = self.soft_delete_col.as_deref().unwrap_or("deleted_at");
                let val = self.soft_delete_val.clone().unwrap_or(SqlValue::Int(0));
                params.push(val);
                let mut sql = format!(
                    "UPDATE {q_table} SET {} = {}",
                    dialect.quote_ident(col),
                    dialect.placeholder(params.len())
                );
                self.append_where_clause(&mut sql, &mut params, dialect);
                (sql, params)
            }
        }
    }

    fn append_where_clause(&self, sql: &mut String, params: &mut Vec<SqlValue>, dialect: Dialect) {
        let mut parts = Vec::new();
        for (col, op, val) in &self.wheres {
            params.push(val.clone());
            parts.push(format!(
                "{} {op} {}",
                dialect.quote_ident(col),
                dialect.placeholder(params.len())
            ));
        }
        if let Some((col, val)) = &self.cursor {
            params.push(val.clone());
            parts.push(format!(
                "{} > {}",
                dialect.quote_ident(col),
                dialect.placeholder(params.len())
            ));
        }
        if !parts.is_empty() {
            sql.push_str(&format!(" WHERE {}", parts.join(" AND ")));
        }
    }
}

/// Async database backend trait.
pub trait DbBackend: Send + Sync {
    fn dialect(&self) -> Dialect;
    fn execute<'a>(&'a self, sql: &'a str, params: &'a [SqlValue])
        -> DbFuture<'a, Result<u64, DbError>>;
    fn query<'a>(
        &'a self,
        sql: &'a str,
        params: &'a [SqlValue],
    ) -> DbFuture<'a, Result<Vec<SqlRow>, DbError>>;
    fn begin(&self) -> DbFuture<'_, Result<(), DbError>>;
    fn commit(&self) -> DbFuture<'_, Result<(), DbError>>;
    fn rollback(&self) -> DbFuture<'_, Result<(), DbError>>;
    fn savepoint<'a>(&'a self, name: &'a str) -> DbFuture<'a, Result<(), DbError>>;
    fn release_savepoint<'a>(&'a self, name: &'a str) -> DbFuture<'a, Result<(), DbError>>;
    fn rollback_to_savepoint<'a>(&'a self, name: &'a str) -> DbFuture<'a, Result<(), DbError>>;
    fn ping(&self) -> DbFuture<'_, Result<(), DbError>>;
}

/// High-level database handle with transactions, savepoints, and slow-query logging.
#[derive(Clone)]
pub struct KilatDB {
    backend: Arc<dyn DbBackend>,
    slow_query_threshold: Option<Duration>,
    slow_query_hook: Option<SlowQueryHook>,
}

impl KilatDB {
    /// Wrap a [`DbBackend`] in a [`KilatDB`] handle.
    pub fn new(backend: Arc<dyn DbBackend>) -> Self {
        Self {
            backend,
            slow_query_threshold: None,
            slow_query_hook: None,
        }
    }

    /// Create a [`KilatDB`] backed by [`InMemorySqlBackend`].
    pub fn in_memory(dialect: Dialect) -> Self {
        Self::new(Arc::new(InMemorySqlBackend::new(dialect)))
    }

    /// Configure a slow-query logging hook invoked when execution exceeds `threshold`.
    pub fn with_slow_query_hook(mut self, threshold: Duration, hook: SlowQueryHook) -> Self {
        self.slow_query_threshold = Some(threshold);
        self.slow_query_hook = Some(hook);
        self
    }

    /// Return the backend's SQL dialect.
    pub fn dialect(&self) -> Dialect {
        self.backend.dialect()
    }

    fn record_timing(&self, sql: &str, elapsed: Duration) {
        if let (Some(threshold), Some(hook)) = (self.slow_query_threshold, &self.slow_query_hook) {
            if elapsed >= threshold {
                hook(sql, elapsed);
            }
        }
    }

    /// Execute a statement and return affected row count.
    pub async fn execute(&self, sql: &str, params: &[SqlValue]) -> Result<u64, DbError> {
        let start = Instant::now();
        let res = self.backend.execute(sql, params).await;
        self.record_timing(sql, start.elapsed());
        res
    }

    /// Execute a query and return matching rows.
    pub async fn query(&self, sql: &str, params: &[SqlValue]) -> Result<Vec<SqlRow>, DbError> {
        let start = Instant::now();
        let res = self.backend.query(sql, params).await;
        self.record_timing(sql, start.elapsed());
        res
    }

    /// Execute a [`QueryBuilder`] statement (INSERT/UPDATE/DELETE/UPSERT).
    pub async fn execute_builder(&self, qb: &QueryBuilder) -> Result<u64, DbError> {
        let (sql, params) = qb.build(self.dialect());
        self.execute(&sql, &params).await
    }

    /// Execute a [`QueryBuilder`] SELECT query.
    pub async fn query_builder(&self, qb: &QueryBuilder) -> Result<Vec<SqlRow>, DbError> {
        let (sql, params) = qb.build(self.dialect());
        self.query(&sql, &params).await
    }

    /// Health-check the database connection.
    pub async fn ping(&self) -> Result<(), DbError> {
        self.backend.ping().await
    }

    /// Run `f` inside a transaction, committing on `Ok` and rolling back on `Err`.
    pub async fn tx<F, Fut, T>(&self, f: F) -> Result<T, DbError>
    where
        F: FnOnce(KilatDB) -> Fut,
        Fut: Future<Output = Result<T, DbError>>,
    {
        self.backend.begin().await?;
        match f(self.clone()).await {
            Ok(val) => {
                self.backend.commit().await?;
                Ok(val)
            }
            Err(err) => {
                let _ = self.backend.rollback().await;
                Err(err)
            }
        }
    }

    /// Run `f` inside a named savepoint, releasing on `Ok` and rolling back to savepoint on `Err`.
    pub async fn savepoint<F, Fut, T>(&self, name: &str, f: F) -> Result<T, DbError>
    where
        F: FnOnce(KilatDB) -> Fut,
        Fut: Future<Output = Result<T, DbError>>,
    {
        self.backend.savepoint(name).await?;
        match f(self.clone()).await {
            Ok(val) => {
                self.backend.release_savepoint(name).await?;
                Ok(val)
            }
            Err(err) => {
                let _ = self.backend.rollback_to_savepoint(name).await;
                Err(err)
            }
        }
    }
}

// ============================================================================
// In-Memory SQL Backend (pure Rust)
// ============================================================================

#[derive(Debug, Clone)]
struct InMemTable {
    columns: Vec<String>,
    pk_cols: Vec<String>,
    rows: Vec<Vec<SqlValue>>,
}

#[derive(Debug, Clone)]
struct InMemState {
    tables: BTreeMap<String, InMemTable>,
    tx_snapshot: Option<BTreeMap<String, InMemTable>>,
    savepoints: Vec<(String, BTreeMap<String, InMemTable>)>,
}

/// Pure-Rust in-memory SQL backend supporting DDL, CRUD, upserts, joins, transactions & savepoints.
#[derive(Clone)]
pub struct InMemorySqlBackend {
    dialect: Dialect,
    state: Arc<RwLock<InMemState>>,
    tx_lock: Arc<Mutex<()>>,
}

impl InMemorySqlBackend {
    pub fn new(dialect: Dialect) -> Self {
        Self {
            dialect,
            state: Arc::new(RwLock::new(InMemState {
                tables: BTreeMap::new(),
                tx_snapshot: None,
                savepoints: Vec::new(),
            })),
            tx_lock: Arc::new(Mutex::new(())),
        }
    }
}

fn unquote_ident(s: &str) -> String {
    let s = s.trim();
    if (s.starts_with('"') && s.ends_with('"') && s.len() >= 2)
        || (s.starts_with('`') && s.ends_with('`') && s.len() >= 2)
    {
        s[1..s.len() - 1].to_string()
    } else {
        s.to_string()
    }
}

fn split_top_level(s: &str, delim: char) -> Vec<String> {
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut in_sq = false;
    let mut in_dq = false;
    let mut start = 0usize;
    for (idx, ch) in s.char_indices() {
        match ch {
            '\'' if !in_dq => in_sq = !in_sq,
            '"' if !in_sq => in_dq = !in_dq,
            '(' if !in_sq && !in_dq => depth += 1,
            ')' if !in_sq && !in_dq => depth = depth.saturating_sub(1),
            c if c == delim && depth == 0 && !in_sq && !in_dq => {
                parts.push(s[start..idx].trim().to_string());
                start = idx + ch.len_utf8();
            }
            _ => {}
        }
    }
    let tail = s[start..].trim();
    if !tail.is_empty() {
        parts.push(tail.to_string());
    }
    parts
}

fn parse_literal_or_param(
    expr: &str,
    params: &[SqlValue],
    param_cursor: &mut usize,
) -> Result<SqlValue, DbError> {
    let t = expr.trim();
    if t == "?" {
        let val = params
            .get(*param_cursor)
            .ok_or_else(|| DbError("missing positional parameter".to_string()))?
            .clone();
        *param_cursor += 1;
        return Ok(val);
    }
    if let Some(rest) = t.strip_prefix('$') {
        if let Ok(idx) = rest.parse::<usize>() {
            if idx == 0 || idx > params.len() {
                return Err(DbError(format!("parameter ${idx} out of range")));
            }
            return Ok(params[idx - 1].clone());
        }
    }
    if t.eq_ignore_ascii_case("NULL") {
        return Ok(SqlValue::Null);
    }
    if t.eq_ignore_ascii_case("TRUE") {
        return Ok(SqlValue::Bool(true));
    }
    if t.eq_ignore_ascii_case("FALSE") {
        return Ok(SqlValue::Bool(false));
    }
    if t.starts_with('\'') && t.ends_with('\'') && t.len() >= 2 {
        return Ok(SqlValue::Text(t[1..t.len() - 1].replace("''", "'")));
    }
    if let Ok(i) = t.parse::<i64>() {
        return Ok(SqlValue::Int(i));
    }
    if let Ok(f) = t.parse::<f64>() {
        return Ok(SqlValue::Float(f));
    }
    Err(DbError(format!("unsupported SQL literal/param: {t}")))
}

fn cmp_sql_values(a: &SqlValue, b: &SqlValue) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    match (a, b) {
        (SqlValue::Null, SqlValue::Null) => Ordering::Equal,
        (SqlValue::Null, _) => Ordering::Less,
        (_, SqlValue::Null) => Ordering::Greater,
        (SqlValue::Int(x), SqlValue::Int(y)) => x.cmp(y),
        (SqlValue::Float(x), SqlValue::Float(y)) => x.partial_cmp(y).unwrap_or(Ordering::Equal),
        (SqlValue::Int(x), SqlValue::Float(y)) => {
            (*x as f64).partial_cmp(y).unwrap_or(Ordering::Equal)
        }
        (SqlValue::Float(x), SqlValue::Int(y)) => {
            x.partial_cmp(&(*y as f64)).unwrap_or(Ordering::Equal)
        }
        (SqlValue::Bool(x), SqlValue::Bool(y)) => x.cmp(y),
        (SqlValue::Text(x), SqlValue::Text(y)) => x.cmp(y),
        (SqlValue::Blob(x), SqlValue::Blob(y)) => x.cmp(y),
        _ => Ordering::Equal,
    }
}

fn eval_where(
    where_str: &str,
    row_cols: &[String],
    row_vals: &[SqlValue],
    params: &[SqlValue],
    param_cursor: &mut usize,
) -> Result<bool, DbError> {
    if where_str.trim().is_empty() {
        return Ok(true);
    }
    // Split on " AND " (case-insensitive)
    let upper = where_str.to_uppercase();
    let mut predicates = Vec::new();
    let mut pos = 0usize;
    while let Some(found) = upper[pos..].find(" AND ") {
        predicates.push(where_str[pos..pos + found].trim());
        pos += found + 5;
    }
    predicates.push(where_str[pos..].trim());

    let mut matched = true;
    for pred in predicates {
        let (lhs_str, op, rhs_str) = if let Some((l, r)) = pred.split_once(">=") {
            (l.trim(), ">=", r.trim())
        } else if let Some((l, r)) = pred.split_once("<=") {
            (l.trim(), "<=", r.trim())
        } else if let Some((l, r)) = pred.split_once("!=") {
            (l.trim(), "!=", r.trim())
        } else if let Some((l, r)) = pred.split_once('=') {
            (l.trim(), "=", r.trim())
        } else if let Some((l, r)) = pred.split_once('>') {
            (l.trim(), ">", r.trim())
        } else if let Some((l, r)) = pred.split_once('<') {
            (l.trim(), "<", r.trim())
        } else {
            return Err(DbError(format!("unsupported WHERE predicate: {pred}")));
        };

        let rhs = parse_literal_or_param(rhs_str, params, param_cursor)?;
        let col_name = unquote_ident(lhs_str);
        let col_short = col_name
            .split_once('.')
            .map(|(_, c)| unquote_ident(c))
            .unwrap_or_else(|| col_name.clone());

        let suffix = format!(".{col_short}").to_ascii_lowercase();
        let lhs = row_cols
            .iter()
            .position(|c| {
                c.eq_ignore_ascii_case(&col_name)
                    || c.eq_ignore_ascii_case(&col_short)
                    || c.to_ascii_lowercase().ends_with(&suffix)
            })
            .and_then(|idx| row_vals.get(idx))
            .cloned()
            .unwrap_or(SqlValue::Null);

        let ord = cmp_sql_values(&lhs, &rhs);
        let ok = match op {
            "=" => ord == std::cmp::Ordering::Equal,
            "!=" => ord != std::cmp::Ordering::Equal,
            ">" => ord == std::cmp::Ordering::Greater,
            "<" => ord == std::cmp::Ordering::Less,
            ">=" => ord != std::cmp::Ordering::Less,
            "<=" => ord != std::cmp::Ordering::Greater,
            _ => false,
        };
        if !ok {
            matched = false;
        }
    }
    Ok(matched)
}

impl InMemorySqlBackend {
    fn exec_inner(&self, sql: &str, params: &[SqlValue]) -> Result<u64, DbError> {
        let trimmed = sql.trim().trim_end_matches(';').trim();
        let upper = trimmed.to_uppercase();

        if upper.starts_with("CREATE TABLE") {
            let after_create = trimmed["CREATE TABLE".len()..].trim();
            let after_exists = if after_create.to_uppercase().starts_with("IF NOT EXISTS") {
                after_create["IF NOT EXISTS".len()..].trim()
            } else {
                after_create
            };
            let paren_idx = after_exists
                .find('(')
                .ok_or_else(|| DbError("invalid CREATE TABLE syntax".to_string()))?;
            let table_name = unquote_ident(&after_exists[..paren_idx]);
            let cols_body = after_exists[paren_idx + 1..]
                .trim()
                .strip_suffix(')')
                .ok_or_else(|| DbError("missing ')' in CREATE TABLE".to_string()))?;

            let mut columns = Vec::new();
            let mut pk_cols = Vec::new();
            for def in split_top_level(cols_body, ',') {
                let def_upper = def.to_uppercase();
                if def_upper.starts_with("PRIMARY KEY") {
                    if let (Some(s), Some(e)) = (def.find('('), def.rfind(')')) {
                        for k in split_top_level(&def[s + 1..e], ',') {
                            pk_cols.push(unquote_ident(&k));
                        }
                    }
                    continue;
                }
                let first_tok = def
                    .split_whitespace()
                    .next()
                    .ok_or_else(|| DbError("empty column definition".to_string()))?;
                let col_name = unquote_ident(first_tok);
                if def_upper.contains("PRIMARY KEY") {
                    pk_cols.push(col_name.clone());
                }
                columns.push(col_name);
            }

            let mut st = self.state.write().map_err(|_| DbError("lock poisoned".into()))?;
            st.tables.entry(table_name).or_insert(InMemTable {
                columns,
                pk_cols,
                rows: Vec::new(),
            });
            return Ok(0);
        }

        if upper.starts_with("DROP TABLE") {
            let rest = trimmed["DROP TABLE".len()..].trim();
            let rest = if rest.to_uppercase().starts_with("IF EXISTS") {
                rest["IF EXISTS".len()..].trim()
            } else {
                rest
            };
            let table_name = unquote_ident(rest);
            let mut st = self.state.write().map_err(|_| DbError("lock poisoned".into()))?;
            st.tables.remove(&table_name);
            return Ok(0);
        }

        if upper.starts_with("INSERT INTO") {
            let after_into = trimmed["INSERT INTO".len()..].trim();
            let p1 = after_into
                .find('(')
                .ok_or_else(|| DbError("invalid INSERT syntax".into()))?;
            let table_name = unquote_ident(&after_into[..p1]);
            let rest = &after_into[p1 + 1..];
            let p1_end = rest
                .find(')')
                .ok_or_else(|| DbError("invalid INSERT column list".into()))?;
            let col_names: Vec<String> = split_top_level(&rest[..p1_end], ',')
                .into_iter()
                .map(|c| unquote_ident(&c))
                .collect();

            let after_cols = rest[p1_end + 1..].trim();
            let after_cols_upper = after_cols.to_uppercase();
            let val_pos = after_cols_upper
                .find("VALUES")
                .ok_or_else(|| DbError("missing VALUES in INSERT".into()))?;
            let after_vals = after_cols[val_pos + "VALUES".len()..].trim();
            let v_start = after_vals
                .find('(')
                .ok_or_else(|| DbError("missing '(' after VALUES".into()))?;
            // Find matching ')'
            let mut depth = 0usize;
            let mut v_end = None;
            for (i, ch) in after_vals[v_start..].char_indices() {
                match ch {
                    '(' => depth += 1,
                    ')' => {
                        depth -= 1;
                        if depth == 0 {
                            v_end = Some(v_start + i);
                            break;
                        }
                    }
                    _ => {}
                }
            }
            let v_end = v_end.ok_or_else(|| DbError("unclosed VALUES (...)".into()))?;
            let val_exprs = split_top_level(&after_vals[v_start + 1..v_end], ',');
            if val_exprs.len() != col_names.len() {
                return Err(DbError("column/value count mismatch".into()));
            }
            let mut cursor = 0usize;
            let mut parsed_vals = Vec::with_capacity(val_exprs.len());
            for expr in val_exprs {
                parsed_vals.push(parse_literal_or_param(&expr, params, &mut cursor)?);
            }

            let suffix = after_vals[v_end + 1..].trim();
            let suffix_upper = suffix.to_uppercase();

            let mut st = self.state.write().map_err(|_| DbError("lock poisoned".into()))?;
            let tbl = st
                .tables
                .get_mut(&table_name)
                .ok_or_else(|| DbError(format!("no such table: {table_name}")))?;

            let mut new_row = vec![SqlValue::Null; tbl.columns.len()];
            for (cname, val) in col_names.iter().zip(parsed_vals.into_iter()) {
                let idx = tbl
                    .columns
                    .iter()
                    .position(|c| c.eq_ignore_ascii_case(cname))
                    .ok_or_else(|| DbError(format!("unknown column {cname}")))?;
                new_row[idx] = val;
            }

            // Determine conflict keys if upsert
            let mut conflict_indices: Vec<usize> = Vec::new();
            let mut is_upsert = false;
            let mut do_nothing = false;
            if suffix_upper.starts_with("ON CONFLICT") {
                is_upsert = true;
                if let (Some(cs), Some(ce)) = (suffix.find('('), suffix.find(')')) {
                    for kc in split_top_level(&suffix[cs + 1..ce], ',') {
                        let kname = unquote_ident(&kc);
                        if let Some(idx) = tbl.columns.iter().position(|c| c.eq_ignore_ascii_case(&kname)) {
                            conflict_indices.push(idx);
                        }
                    }
                }
                if suffix_upper.contains("DO NOTHING") {
                    do_nothing = true;
                }
            } else if suffix_upper.starts_with("ON DUPLICATE KEY UPDATE") {
                is_upsert = true;
                for pk in &tbl.pk_cols {
                    if let Some(idx) = tbl.columns.iter().position(|c| c.eq_ignore_ascii_case(pk)) {
                        conflict_indices.push(idx);
                    }
                }
            }

            if is_upsert && !conflict_indices.is_empty() {
                if let Some(existing_pos) = tbl.rows.iter().position(|r| {
                    conflict_indices
                        .iter()
                        .all(|&idx| cmp_sql_values(&r[idx], &new_row[idx]) == std::cmp::Ordering::Equal)
                }) {
                    if !do_nothing {
                        for (i, cname) in tbl.columns.iter().enumerate() {
                            if col_names.iter().any(|c| c.eq_ignore_ascii_case(cname)) {
                                tbl.rows[existing_pos][i] = new_row[i].clone();
                            }
                        }
                        return Ok(1);
                    }
                    return Ok(0);
                }
            }

            tbl.rows.push(new_row);
            return Ok(1);
        }

        if upper.starts_with("UPDATE") {
            let after_upd = trimmed["UPDATE".len()..].trim();
            let upper_after = after_upd.to_uppercase();
            let set_pos = upper_after
                .find(" SET ")
                .ok_or_else(|| DbError("missing SET in UPDATE".into()))?;
            let table_name = unquote_ident(&after_upd[..set_pos]);
            let rest = &after_upd[set_pos + 5..];
            let rest_upper = rest.to_uppercase();
            let (set_str, where_str) = if let Some(wp) = rest_upper.find(" WHERE ") {
                (&rest[..wp], &rest[wp + 7..])
            } else {
                (rest, "")
            };

            let mut cursor = 0usize;
            let mut assignments = Vec::new();
            for assign in split_top_level(set_str, ',') {
                let (c, v) = assign
                    .split_once('=')
                    .ok_or_else(|| DbError(format!("invalid SET assignment: {assign}")))?;
                let val = parse_literal_or_param(v, params, &mut cursor)?;
                assignments.push((unquote_ident(c), val));
            }

            let mut st = self.state.write().map_err(|_| DbError("lock poisoned".into()))?;
            let tbl = st
                .tables
                .get_mut(&table_name)
                .ok_or_else(|| DbError(format!("no such table: {table_name}")))?;

            let cols = tbl.columns.clone();
            let mut updated = 0u64;
            for row in &mut tbl.rows {
                let mut wc = cursor;
                if eval_where(where_str, &cols, row, params, &mut wc)? {
                    for (cname, val) in &assignments {
                        if let Some(idx) = cols.iter().position(|c| c.eq_ignore_ascii_case(cname)) {
                            row[idx] = val.clone();
                        }
                    }
                    updated += 1;
                }
            }
            return Ok(updated);
        }

        if upper.starts_with("DELETE FROM") {
            let after_del = trimmed["DELETE FROM".len()..].trim();
            let upper_after = after_del.to_uppercase();
            let (table_name, where_str) = if let Some(wp) = upper_after.find(" WHERE ") {
                (unquote_ident(&after_del[..wp]), &after_del[wp + 7..])
            } else {
                (unquote_ident(after_del), "")
            };

            let mut st = self.state.write().map_err(|_| DbError("lock poisoned".into()))?;
            let tbl = st
                .tables
                .get_mut(&table_name)
                .ok_or_else(|| DbError(format!("no such table: {table_name}")))?;
            let cols = tbl.columns.clone();
            let before = tbl.rows.len();
            let mut kept = Vec::with_capacity(before);
            for row in tbl.rows.drain(..) {
                let mut wc = 0usize;
                if !eval_where(where_str, &cols, &row, params, &mut wc)? {
                    kept.push(row);
                }
            }
            let deleted = (before - kept.len()) as u64;
            tbl.rows = kept;
            return Ok(deleted);
        }

        Err(DbError(format!("unsupported SQL statement: {trimmed}")))
    }

    fn query_inner(&self, sql: &str, params: &[SqlValue]) -> Result<Vec<SqlRow>, DbError> {
        let trimmed = sql.trim().trim_end_matches(';').trim();
        let upper = trimmed.to_uppercase();

        if upper == "SELECT 1" {
            return Ok(vec![SqlRow::new(vec![("1".to_string(), SqlValue::Int(1))])]);
        }

        if !upper.starts_with("SELECT ") {
            return Err(DbError(format!("expected SELECT query, got: {trimmed}")));
        }

        let after_sel = &trimmed["SELECT ".len()..];
        let after_sel_upper = after_sel.to_uppercase();
        let from_pos = after_sel_upper
            .find(" FROM ")
            .ok_or_else(|| DbError("missing FROM in SELECT".into()))?;
        let sel_cols_str = after_sel[..from_pos].trim();
        let mut rest = after_sel[from_pos + 6..].trim();

        // Extract LIMIT / OFFSET / ORDER BY / WHERE / JOIN from the end backwards
        let mut limit: Option<usize> = None;
        let mut offset: Option<usize> = None;

        let rest_upper = rest.to_uppercase();
        if let Some(op) = rest_upper.rfind(" OFFSET ") {
            offset = rest[op + 8..].trim().parse::<usize>().ok();
            rest = rest[..op].trim();
        }
        let rest_upper = rest.to_uppercase();
        if let Some(lp) = rest_upper.rfind(" LIMIT ") {
            limit = rest[lp + 7..].trim().parse::<usize>().ok();
            rest = rest[..lp].trim();
        }
        let rest_upper = rest.to_uppercase();
        let order_str = if let Some(obp) = rest_upper.rfind(" ORDER BY ") {
            let o = rest[obp + 10..].trim();
            rest = rest[..obp].trim();
            o
        } else {
            ""
        };
        let rest_upper = rest.to_uppercase();
        let where_str = if let Some(wp) = rest_upper.rfind(" WHERE ") {
            let w = rest[wp + 7..].trim();
            rest = rest[..wp].trim();
            w
        } else {
            ""
        };

        // Check for JOIN
        let rest_upper = rest.to_uppercase();
        let (base_table, join_info) = if let Some(jp) = rest_upper.find(" INNER JOIN ") {
            let bt = unquote_ident(&rest[..jp]);
            let j_rest = rest[jp + 12..].trim();
            (bt, Some((JoinKind::Inner, j_rest)))
        } else if let Some(jp) = rest_upper.find(" LEFT JOIN ") {
            let bt = unquote_ident(&rest[..jp]);
            let j_rest = rest[jp + 11..].trim();
            (bt, Some((JoinKind::Left, j_rest)))
        } else {
            (unquote_ident(rest), None)
        };

        let st = self.state.read().map_err(|_| DbError("lock poisoned".into()))?;
        let base_tbl = st
            .tables
            .get(&base_table)
            .ok_or_else(|| DbError(format!("no such table: {base_table}")))?;

        let mut combined_cols: Vec<String> = base_tbl
            .columns
            .iter()
            .map(|c| format!("{base_table}.{c}"))
            .collect();
        let mut combined_rows: Vec<Vec<SqlValue>> = base_tbl.rows.clone();

        if let Some((jkind, j_rest)) = join_info {
            let j_upper = j_rest.to_uppercase();
            let on_pos = j_upper
                .find(" ON ")
                .ok_or_else(|| DbError("missing ON in JOIN".into()))?;
            let j_table = unquote_ident(&j_rest[..on_pos]);
            let on_expr = j_rest[on_pos + 4..].trim();
            let (l_col, r_col) = on_expr
                .split_once('=')
                .ok_or_else(|| DbError("invalid JOIN ON clause".into()))?;
            let l_col = unquote_ident(l_col);
            let r_col = unquote_ident(r_col);

            let right_tbl = st
                .tables
                .get(&j_table)
                .ok_or_else(|| DbError(format!("no such table: {j_table}")))?;

            let l_idx = combined_cols
                .iter()
                .position(|c| c.eq_ignore_ascii_case(&l_col) || c.ends_with(&format!(".{l_col}")))
                .ok_or_else(|| DbError(format!("unknown join column {l_col}")))?;
            let r_idx = right_tbl
                .columns
                .iter()
                .position(|c| {
                    format!("{j_table}.{c}").eq_ignore_ascii_case(&r_col)
                        || c.eq_ignore_ascii_case(&r_col)
                })
                .ok_or_else(|| DbError(format!("unknown join column {r_col}")))?;

            for rc in &right_tbl.columns {
                combined_cols.push(format!("{j_table}.{rc}"));
            }

            let mut joined = Vec::new();
            for lrow in &combined_rows {
                let mut any_match = false;
                for rrow in &right_tbl.rows {
                    if cmp_sql_values(&lrow[l_idx], &rrow[r_idx]) == std::cmp::Ordering::Equal {
                        let mut merged = lrow.clone();
                        merged.extend(rrow.clone());
                        joined.push(merged);
                        any_match = true;
                    }
                }
                if !any_match && jkind == JoinKind::Left {
                    let mut merged = lrow.clone();
                    merged.extend(vec![SqlValue::Null; right_tbl.columns.len()]);
                    joined.push(merged);
                }
            }
            combined_rows = joined;
        }

        // Filter WHERE
        let mut filtered = Vec::new();
        for row in combined_rows {
            let mut wc = 0usize;
            if eval_where(where_str, &combined_cols, &row, params, &mut wc)? {
                filtered.push(row);
            }
        }

        // ORDER BY
        if !order_str.is_empty() {
            let order_specs: Vec<(String, bool)> = split_top_level(order_str, ',')
                .into_iter()
                .map(|part| {
                    let mut toks = part.split_whitespace();
                    let col = unquote_ident(toks.next().unwrap_or(""));
                    let desc = toks
                        .next()
                        .map(|d| d.eq_ignore_ascii_case("DESC"))
                        .unwrap_or(false);
                    (col, desc)
                })
                .collect();

            filtered.sort_by(|a, b| {
                for (col, desc) in &order_specs {
                    let idx = combined_cols
                        .iter()
                        .position(|c| c.eq_ignore_ascii_case(col) || c.ends_with(&format!(".{col}")));
                    if let Some(i) = idx {
                        let ord = cmp_sql_values(&a[i], &b[i]);
                        let ord = if *desc { ord.reverse() } else { ord };
                        if ord != std::cmp::Ordering::Equal {
                            return ord;
                        }
                    }
                }
                std::cmp::Ordering::Equal
            });
        }

        // OFFSET & LIMIT
        let start = offset.unwrap_or(0).min(filtered.len());
        let end = limit
            .map(|l| start.saturating_add(l).min(filtered.len()))
            .unwrap_or(filtered.len());
        let slice = &filtered[start..end];

        // Project columns
        let want_all = sel_cols_str == "*";
        let proj_cols: Vec<String> = if want_all {
            combined_cols
                .iter()
                .map(|c| c.split('.').next_back().unwrap_or(c).to_string())
                .collect()
        } else {
            split_top_level(sel_cols_str, ',')
                .into_iter()
                .map(|c| unquote_ident(&c))
                .collect()
        };

        let mut out = Vec::with_capacity(slice.len());
        for row in slice {
            let mut pairs = Vec::with_capacity(proj_cols.len());
            if want_all {
                for (i, cname) in proj_cols.iter().enumerate() {
                    pairs.push((cname.clone(), row[i].clone()));
                }
            } else {
                for cname in &proj_cols {
                    let idx = combined_cols
                        .iter()
                        .position(|c| {
                            c.eq_ignore_ascii_case(cname) || c.ends_with(&format!(".{cname}"))
                        })
                        .ok_or_else(|| DbError(format!("unknown column {cname}")))?;
                    let short = cname.split('.').next_back().unwrap_or(cname).to_string();
                    pairs.push((short, row[idx].clone()));
                }
            }
            out.push(SqlRow::new(pairs));
        }

        Ok(out)
    }
}

impl DbBackend for InMemorySqlBackend {
    fn dialect(&self) -> Dialect {
        self.dialect
    }

    fn execute<'a>(
        &'a self,
        sql: &'a str,
        params: &'a [SqlValue],
    ) -> DbFuture<'a, Result<u64, DbError>> {
        Box::pin(async move { self.exec_inner(sql, params) })
    }

    fn query<'a>(
        &'a self,
        sql: &'a str,
        params: &'a [SqlValue],
    ) -> DbFuture<'a, Result<Vec<SqlRow>, DbError>> {
        Box::pin(async move { self.query_inner(sql, params) })
    }

    fn begin(&self) -> DbFuture<'_, Result<(), DbError>> {
        Box::pin(async move {
            let _guard = self.tx_lock.lock().map_err(|_| DbError("lock poisoned".into()))?;
            let mut st = self.state.write().map_err(|_| DbError("lock poisoned".into()))?;
            st.tx_snapshot = Some(st.tables.clone());
            st.savepoints.clear();
            Ok(())
        })
    }

    fn commit(&self) -> DbFuture<'_, Result<(), DbError>> {
        Box::pin(async move {
            let _guard = self.tx_lock.lock().map_err(|_| DbError("lock poisoned".into()))?;
            let mut st = self.state.write().map_err(|_| DbError("lock poisoned".into()))?;
            st.tx_snapshot = None;
            st.savepoints.clear();
            Ok(())
        })
    }

    fn rollback(&self) -> DbFuture<'_, Result<(), DbError>> {
        Box::pin(async move {
            let _guard = self.tx_lock.lock().map_err(|_| DbError("lock poisoned".into()))?;
            let mut st = self.state.write().map_err(|_| DbError("lock poisoned".into()))?;
            if let Some(snap) = st.tx_snapshot.take() {
                st.tables = snap;
            }
            st.savepoints.clear();
            Ok(())
        })
    }

    fn savepoint<'a>(&'a self, name: &'a str) -> DbFuture<'a, Result<(), DbError>> {
        Box::pin(async move {
            let mut st = self.state.write().map_err(|_| DbError("lock poisoned".into()))?;
            let snap = st.tables.clone();
            st.savepoints.push((name.to_string(), snap));
            Ok(())
        })
    }

    fn release_savepoint<'a>(&'a self, name: &'a str) -> DbFuture<'a, Result<(), DbError>> {
        Box::pin(async move {
            let mut st = self.state.write().map_err(|_| DbError("lock poisoned".into()))?;
            if let Some(pos) = st.savepoints.iter().rposition(|(n, _)| n == name) {
                st.savepoints.truncate(pos);
            }
            Ok(())
        })
    }

    fn rollback_to_savepoint<'a>(&'a self, name: &'a str) -> DbFuture<'a, Result<(), DbError>> {
        Box::pin(async move {
            let mut st = self.state.write().map_err(|_| DbError("lock poisoned".into()))?;
            if let Some(pos) = st.savepoints.iter().rposition(|(n, _)| n == name) {
                let snap = st.savepoints[pos].1.clone();
                st.tables = snap;
                st.savepoints.truncate(pos);
                Ok(())
            } else {
                Err(DbError(format!("unknown savepoint: {name}")))
            }
        })
    }

    fn ping(&self) -> DbFuture<'_, Result<(), DbError>> {
        Box::pin(async move {
            self.query_inner("SELECT 1", &[]).await_or_sync();
            Ok(())
        })
    }
}

trait ResultExt {
    fn await_or_sync(self);
}
impl<T, E> ResultExt for Result<T, E> {
    fn await_or_sync(self) {}
}

// ============================================================================
// Migrator (`_kilat_migrations` + `0001_*.up.sql` / `.down.sql`)
// ============================================================================

/// A versioned database migration with up and down SQL scripts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Migration {
    pub version: u64,
    pub name: String,
    pub up_sql: String,
    pub down_sql: String,
}

/// Database migration runner tracking applied versions in `_kilat_migrations`.
#[derive(Debug, Clone, Default)]
pub struct Migrator {
    migrations: Vec<Migration>,
}

impl Migrator {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a migration programmatically.
    pub fn add_migration(
        mut self,
        version: u64,
        name: impl Into<String>,
        up_sql: impl Into<String>,
        down_sql: impl Into<String>,
    ) -> Self {
        self.migrations.push(Migration {
            version,
            name: name.into(),
            up_sql: up_sql.into(),
            down_sql: down_sql.into(),
        });
        self.migrations.sort_by_key(|m| m.version);
        self
    }

    /// Load `0001_name.up.sql` / `0001_name.down.sql` migration pairs from `dir`.
    pub fn from_dir(dir: impl AsRef<Path>) -> Result<Self, DbError> {
        let mut by_version: BTreeMap<u64, (String, Option<String>, Option<String>)> =
            BTreeMap::new();
        let entries = std::fs::read_dir(dir.as_ref())
            .map_err(|e| DbError(format!("failed to read migrations dir: {e}")))?;

        for entry in entries {
            let entry = entry.map_err(|e| DbError(e.to_string()))?;
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let fname = match path.file_name().and_then(|s| s.to_str()) {
                Some(s) => s,
                None => continue,
            };
            let (stem, is_up) = if let Some(s) = fname.strip_suffix(".up.sql") {
                (s, true)
            } else if let Some(s) = fname.strip_suffix(".down.sql") {
                (s, false)
            } else {
                continue;
            };
            let (ver_str, name) = stem.split_once('_').unwrap_or((stem, "migration"));
            let version = ver_str
                .parse::<u64>()
                .map_err(|_| DbError(format!("invalid migration version in '{fname}'")))?;
            let sql = std::fs::read_to_string(&path)
                .map_err(|e| DbError(format!("failed to read '{fname}': {e}")))?;

            let slot = by_version
                .entry(version)
                .or_insert_with(|| (name.to_string(), None, None));
            if is_up {
                slot.1 = Some(sql);
            } else {
                slot.2 = Some(sql);
            }
        }

        let mut migrator = Self::new();
        for (version, (name, up, down)) in by_version {
            migrator = migrator.add_migration(
                version,
                name,
                up.unwrap_or_default(),
                down.unwrap_or_default(),
            );
        }
        Ok(migrator)
    }

    async fn ensure_table(&self, db: &KilatDB) -> Result<(), DbError> {
        db.execute(
            "CREATE TABLE IF NOT EXISTS _kilat_migrations (version BIGINT PRIMARY KEY, name TEXT, applied_at BIGINT)",
            &[],
        )
        .await?;
        Ok(())
    }

    /// Return sorted list of applied migration versions.
    pub async fn applied(&self, db: &KilatDB) -> Result<Vec<u64>, DbError> {
        self.ensure_table(db).await?;
        let qb = QueryBuilder::select(&["version"])
            .from("_kilat_migrations")
            .order_by("version", Order::Asc);
        let rows = db.query_builder(&qb).await?;
        Ok(rows
            .into_iter()
            .filter_map(|r| r.get_i64("version").map(|v| v as u64))
            .collect())
    }

    /// Apply all pending migrations in ascending version order. Returns count applied.
    pub async fn up(&self, db: &KilatDB) -> Result<usize, DbError> {
        let already = self.applied(db).await?;
        let mut count = 0usize;
        for mig in &self.migrations {
            if already.contains(&mig.version) {
                continue;
            }
            let up_sql = mig.up_sql.clone();
            let version = mig.version as i64;
            let name = mig.name.clone();
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs() as i64;

            db.tx(|tx_db| async move {
                for stmt in up_sql.split(';').map(str::trim).filter(|s| !s.is_empty()) {
                    tx_db.execute(stmt, &[]).await?;
                }
                let ins = QueryBuilder::insert(
                    "_kilat_migrations",
                    &[
                        ("version", SqlValue::Int(version)),
                        ("name", SqlValue::Text(name)),
                        ("applied_at", SqlValue::Int(now)),
                    ],
                );
                tx_db.execute_builder(&ins).await?;
                Ok(())
            })
            .await?;
            count += 1;
        }
        Ok(count)
    }

    /// Roll back the most recent `steps` applied migrations. Returns count rolled back.
    pub async fn down(&self, db: &KilatDB, steps: usize) -> Result<usize, DbError> {
        let applied = self.applied(db).await?;
        let mut rolled = 0usize;
        for ver in applied.into_iter().rev().take(steps) {
            let mig = self
                .migrations
                .iter()
                .find(|m| m.version == ver)
                .ok_or_else(|| DbError(format!("missing down migration for version {ver}")))?;
            let down_sql = mig.down_sql.clone();
            db.tx(|tx_db| async move {
                for stmt in down_sql.split(';').map(str::trim).filter(|s| !s.is_empty()) {
                    tx_db.execute(stmt, &[]).await?;
                }
                let del = QueryBuilder::delete("_kilat_migrations")
                    .where_eq("version", SqlValue::Int(ver as i64));
                tx_db.execute_builder(&del).await?;
                Ok(())
            })
            .await?;
            rolled += 1;
        }
        Ok(rolled)
    }
}

// ============================================================================
// SqlStore implementing `kilatrs::store::Store`
// ============================================================================

/// SQL-backed implementation of [`kilatrs::store::Store`](Store) using [`KilatDB`].
#[derive(Clone)]
pub struct SqlStore {
    db: KilatDB,
    table: String,
    incr_lock: Arc<tokio::sync::Mutex<()>>,
}

impl SqlStore {
    pub fn new(db: KilatDB) -> Self {
        Self {
            db,
            table: "_kilat_store".to_string(),
            incr_lock: Arc::new(tokio::sync::Mutex::new(())),
        }
    }

    pub fn with_table(mut self, table: impl Into<String>) -> Self {
        self.table = table.into();
        self
    }

    /// Create the backing key-value table if it does not already exist.
    pub async fn init(&self) -> Result<(), DbError> {
        let q_tbl = self.db.dialect().quote_ident(&self.table);
        let sql = format!(
            "CREATE TABLE IF NOT EXISTS {q_tbl} (k TEXT PRIMARY KEY, v BLOB, expires_at BIGINT)"
        );
        self.db.execute(&sql, &[]).await?;
        Ok(())
    }

    fn now_ms() -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as i64
    }
}

impl Store for SqlStore {
    fn get(&self, key: &str) -> StoreFuture<'_, Result<Option<Vec<u8>>, StoreError>> {
        let key = key.to_string();
        Box::pin(async move {
            let qb = QueryBuilder::select(&["v", "expires_at"])
                .from(&self.table)
                .where_eq("k", SqlValue::Text(key.clone()));
            let rows = self
                .db
                .query_builder(&qb)
                .await
                .map_err(|e| StoreError(e.0))?;

            let Some(row) = rows.into_iter().next() else {
                return Ok(None);
            };
            if let Some(exp) = row.get_i64("expires_at") {
                if Self::now_ms() >= exp {
                    let del = QueryBuilder::delete(&self.table)
                        .where_eq("k", SqlValue::Text(key));
                    let _ = self.db.execute_builder(&del).await;
                    return Ok(None);
                }
            }
            match row.get("v") {
                Some(SqlValue::Blob(b)) => Ok(Some(b.clone())),
                Some(SqlValue::Text(s)) => Ok(Some(s.as_bytes().to_vec())),
                _ => Ok(None),
            }
        })
    }

    fn set(
        &self,
        key: &str,
        val: Vec<u8>,
        ttl: Option<Duration>,
    ) -> StoreFuture<'_, Result<(), StoreError>> {
        let key = key.to_string();
        Box::pin(async move {
            let exp = ttl
                .map(|d| SqlValue::Int(Self::now_ms() + d.as_millis() as i64))
                .unwrap_or(SqlValue::Null);
            let qb = QueryBuilder::upsert(
                &self.table,
                &[
                    ("k", SqlValue::Text(key)),
                    ("v", SqlValue::Blob(val)),
                    ("expires_at", exp),
                ],
                &["k"],
            );
            self.db
                .execute_builder(&qb)
                .await
                .map_err(|e| StoreError(e.0))?;
            Ok(())
        })
    }

    fn delete(&self, key: &str) -> StoreFuture<'_, Result<(), StoreError>> {
        let key = key.to_string();
        Box::pin(async move {
            let qb = QueryBuilder::delete(&self.table).where_eq("k", SqlValue::Text(key));
            self.db
                .execute_builder(&qb)
                .await
                .map_err(|e| StoreError(e.0))?;
            Ok(())
        })
    }

    fn incr(
        &self,
        key: &str,
        delta: i64,
        ttl: Option<Duration>,
    ) -> StoreFuture<'_, Result<i64, StoreError>> {
        let key = key.to_string();
        Box::pin(async move {
            let _guard = self.incr_lock.lock().await;
            let qb = QueryBuilder::select(&["v", "expires_at"])
                .from(&self.table)
                .where_eq("k", SqlValue::Text(key.clone()));
            let rows = self
                .db
                .query_builder(&qb)
                .await
                .map_err(|e| StoreError(e.0))?;

            let now = Self::now_ms();
            let (current, existing_exp) = match rows.into_iter().next() {
                Some(row) => {
                    let exp = row.get_i64("expires_at");
                    if exp.map(|e| now >= e).unwrap_or(false) {
                        (0i64, None)
                    } else {
                        let bytes = match row.get("v") {
                            Some(SqlValue::Blob(b)) => b.clone(),
                            Some(SqlValue::Text(s)) => s.as_bytes().to_vec(),
                            _ => Vec::new(),
                        };
                        let s = std::str::from_utf8(&bytes)
                            .map_err(|_| StoreError("value is not valid UTF-8".into()))?;
                        let n = s
                            .parse::<i64>()
                            .map_err(|_| StoreError(format!("value '{s}' is not an i64")))?;
                        (n, exp)
                    }
                }
                None => (0i64, None),
            };

            let next = current
                .checked_add(delta)
                .ok_or_else(|| StoreError("integer overflow in incr".into()))?;
            let new_exp = ttl
                .map(|d| SqlValue::Int(now + d.as_millis() as i64))
                .or_else(|| existing_exp.map(SqlValue::Int))
                .unwrap_or(SqlValue::Null);

            let up = QueryBuilder::upsert(
                &self.table,
                &[
                    ("k", SqlValue::Text(key)),
                    ("v", SqlValue::Blob(next.to_string().into_bytes())),
                    ("expires_at", new_exp),
                ],
                &["k"],
            );
            self.db
                .execute_builder(&up)
                .await
                .map_err(|e| StoreError(e.0))?;
            Ok(next)
        })
    }
}

/// Laravel-style route model binding: fetch a single row from `table` where `param_name = id`,
/// returning an RFC 7807 `404 Not Found` [`crate::response::ProblemDetail`] when missing.
pub async fn bind_model(
    db: &KilatDB,
    table: &str,
    param_name: &str,
    id: &str,
) -> Result<SqlRow, crate::response::ProblemDetail> {
    let val = if let Ok(num) = id.parse::<i64>() {
        SqlValue::Int(num)
    } else {
        SqlValue::Text(id.to_string())
    };

    let qb = QueryBuilder::select(&["*"])
        .from(table)
        .where_eq(param_name, val)
        .limit(1);
    let rows = db.query_builder(&qb).await.map_err(|e| {
        crate::response::ProblemDetail::new(
            http::StatusCode::INTERNAL_SERVER_ERROR,
            "Database Error",
            e.0,
        )
    })?;

    rows.into_iter().next().ok_or_else(|| {
        crate::response::ProblemDetail::new(
            http::StatusCode::NOT_FOUND,
            "Not Found",
            format!("{table} record with {param_name}='{id}' not found"),
        )
    })
}
