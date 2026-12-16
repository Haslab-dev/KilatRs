//! Embedded Tokio-native background `JobQueue` (with retries + DLQ) and `CronScheduler`.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{mpsc, watch, Semaphore};
use tokio::task::JoinHandle;

pub type JobFuture = Pin<Box<dyn Future<Output = Result<(), String>> + Send>>;
pub type JobHandler = Arc<dyn Fn(Vec<u8>) -> JobFuture + Send + Sync>;

pub type CronFuture = Pin<Box<dyn Future<Output = ()> + Send>>;
pub type CronCallback = Arc<dyn Fn() -> CronFuture + Send + Sync>;

/// A job that exhausted its retries and was moved to the dead-letter queue (DLQ).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeadLetterJob {
    pub id: u64,
    pub name: String,
    pub payload: Vec<u8>,
    pub attempts: u32,
    pub max_retries: u32,
    pub last_error: String,
    pub failed_at_unix: u64,
}

#[derive(Debug, Clone)]
struct QueuedJob {
    id: u64,
    name: String,
    payload: Vec<u8>,
    attempts: u32,
    max_retries: u32,
}

struct JobQueueInner {
    concurrency: usize,
    base_backoff: Duration,
    handlers: RwLock<HashMap<String, JobHandler>>,
    dlq: Mutex<Vec<DeadLetterJob>>,
    next_id: AtomicU64,
    tx: Mutex<Option<mpsc::UnboundedSender<QueuedJob>>>,
    pending: Mutex<Vec<QueuedJob>>,
    started: AtomicBool,
    shutdown_tx: watch::Sender<bool>,
    dispatcher_handle: tokio::sync::Mutex<Option<JoinHandle<()>>>,
    semaphore: Arc<Semaphore>,
}

/// Embedded Tokio background job queue with bounded concurrency, exponential backoff retries, and DLQ.
#[derive(Clone)]
pub struct JobQueue {
    inner: Arc<JobQueueInner>,
}

impl Default for JobQueue {
    fn default() -> Self {
        Self::new(4)
    }
}

impl JobQueue {
    /// Create a new [`JobQueue`] with the given maximum concurrent worker count.
    pub fn new(concurrency: usize) -> Self {
        let concurrency = concurrency.max(1);
        let (shutdown_tx, _) = watch::channel(false);
        Self {
            inner: Arc::new(JobQueueInner {
                concurrency,
                base_backoff: Duration::from_millis(50),
                handlers: RwLock::new(HashMap::new()),
                dlq: Mutex::new(Vec::new()),
                next_id: AtomicU64::new(1),
                tx: Mutex::new(None),
                pending: Mutex::new(Vec::new()),
                started: AtomicBool::new(false),
                shutdown_tx,
                dispatcher_handle: tokio::sync::Mutex::new(None),
                semaphore: Arc::new(Semaphore::new(concurrency)),
            }),
        }
    }

    /// Configure the base exponential backoff duration (default 50ms).
    pub fn with_base_backoff(mut self, base: Duration) -> Self {
        if let Some(inner) = Arc::get_mut(&mut self.inner) {
            inner.base_backoff = base;
        }
        self
    }

    /// Register an async job handler under `name`.
    pub fn register<F, Fut>(&self, name: impl Into<String>, handler: F)
    where
        F: Fn(Vec<u8>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<(), String>> + Send + 'static,
    {
        let wrapped: JobHandler = Arc::new(move |payload| Box::pin(handler(payload)));
        self.inner
            .handlers
            .write()
            .unwrap()
            .insert(name.into(), wrapped);
    }

    /// Enqueue a job for execution with `max_retries` retry attempts on failure.
    pub fn enqueue(
        &self,
        name: impl Into<String>,
        payload: impl Into<Vec<u8>>,
        max_retries: u32,
    ) -> u64 {
        let id = self.inner.next_id.fetch_add(1, Ordering::Relaxed);
        let job = QueuedJob {
            id,
            name: name.into(),
            payload: payload.into(),
            attempts: 0,
            max_retries,
        };
        if let Some(tx) = self.inner.tx.lock().unwrap().as_ref() {
            if tx.send(job.clone()).is_err() {
                self.inner.pending.lock().unwrap().push(job);
            }
        } else {
            self.inner.pending.lock().unwrap().push(job);
        }
        id
    }

    /// Inspect all jobs currently in the dead-letter queue (DLQ).
    pub fn dlq(&self) -> Vec<DeadLetterJob> {
        self.inner.dlq.lock().unwrap().clone()
    }

    /// Start the background dispatcher and worker pool.
    pub fn start(&self) {
        if self
            .inner
            .started
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return;
        }

        let (tx, mut rx) = mpsc::unbounded_channel::<QueuedJob>();
        {
            let mut tx_guard = self.inner.tx.lock().unwrap();
            *tx_guard = Some(tx.clone());
            let mut pending = self.inner.pending.lock().unwrap();
            for job in pending.drain(..) {
                let _ = tx.send(job);
            }
        }

        let inner = Arc::clone(&self.inner);
        let mut shutdown_rx = inner.shutdown_tx.subscribe();

        let handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    maybe_job = rx.recv() => {
                        let Some(job) = maybe_job else {
                            break;
                        };
                        let Ok(permit) = Arc::clone(&inner.semaphore).acquire_owned().await else {
                            break;
                        };
                        let inner_worker = Arc::clone(&inner);
                        let retry_tx = tx.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            execute_job(inner_worker, retry_tx, job).await;
                        });
                    }
                }
            }
        });

        if let Ok(mut guard) = self.inner.dispatcher_handle.try_lock() {
            *guard = Some(handle);
        }
    }

    /// Gracefully stop the job queue and wait for in-flight workers to finish.
    pub async fn shutdown(&self) {
        let _ = self.inner.shutdown_tx.send(true);
        *self.inner.tx.lock().unwrap() = None;
        if let Some(handle) = self.inner.dispatcher_handle.lock().await.take() {
            let _ = handle.await;
        }
        // Wait for all in-flight worker permits to be released.
        let _ = self
            .inner
            .semaphore
            .acquire_many(self.inner.concurrency as u32)
            .await;
    }
}

async fn execute_job(
    inner: Arc<JobQueueInner>,
    retry_tx: mpsc::UnboundedSender<QueuedJob>,
    mut job: QueuedJob,
) {
    let handler = { inner.handlers.read().unwrap().get(&job.name).cloned() };
    job.attempts += 1;

    let res = match handler {
        Some(h) => h(job.payload.clone()).await,
        None => Err(format!("no handler registered for job '{}'", job.name)),
    };

    if let Err(err) = res {
        if job.attempts <= job.max_retries {
            let exp = 2u32.saturating_pow(job.attempts - 1);
            let delay = inner
                .base_backoff
                .saturating_mul(exp)
                .min(Duration::from_secs(30));
            let mut shutdown_rx = inner.shutdown_tx.subscribe();
            tokio::spawn(async move {
                tokio::select! {
                    _ = tokio::time::sleep(delay) => {
                        let _ = retry_tx.send(job);
                    }
                    _ = shutdown_rx.changed() => {}
                }
            });
        } else {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            inner.dlq.lock().unwrap().push(DeadLetterJob {
                id: job.id,
                name: job.name,
                payload: job.payload,
                attempts: job.attempts,
                max_retries: job.max_retries,
                last_error: err,
                failed_at_unix: now,
            });
        }
    }
}

enum ScheduleKind {
    Interval(Duration),
    Cron(CronExpr),
}

struct CronTaskSpec {
    name: String,
    kind: ScheduleKind,
    callback: CronCallback,
}

struct CronInner {
    specs: Mutex<Vec<CronTaskSpec>>,
    handles: tokio::sync::Mutex<Vec<JoinHandle<()>>>,
    shutdown_tx: watch::Sender<bool>,
    started: AtomicBool,
}

/// Embedded Tokio cron & interval scheduler with graceful shutdown.
#[derive(Clone)]
pub struct CronScheduler {
    inner: Arc<CronInner>,
}

impl Default for CronScheduler {
    fn default() -> Self {
        Self::new()
    }
}

impl CronScheduler {
    /// Create a new [`CronScheduler`].
    pub fn new() -> Self {
        let (shutdown_tx, _) = watch::channel(false);
        Self {
            inner: Arc::new(CronInner {
                specs: Mutex::new(Vec::new()),
                handles: tokio::sync::Mutex::new(Vec::new()),
                shutdown_tx,
                started: AtomicBool::new(false),
            }),
        }
    }

    /// Register a recurring task that runs every `interval`.
    pub fn every<F, Fut>(&self, interval: Duration, name: impl Into<String>, f: F)
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let spec = CronTaskSpec {
            name: name.into(),
            kind: ScheduleKind::Interval(interval.max(Duration::from_millis(1))),
            callback: Arc::new(move || Box::pin(f())),
        };
        if self.inner.started.load(Ordering::SeqCst) {
            let handle = spawn_cron_task(spec, self.inner.shutdown_tx.subscribe());
            if let Ok(mut guard) = self.inner.handles.try_lock() {
                guard.push(handle);
            }
        } else {
            self.inner.specs.lock().unwrap().push(spec);
        }
    }

    /// Register a recurring task using a standard 5-field UTC cron expression
    /// (`minute hour day_of_month month day_of_week`).
    pub fn schedule<F, Fut>(
        &self,
        expr: &str,
        name: impl Into<String>,
        f: F,
    ) -> Result<(), String>
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let parsed = CronExpr::parse(expr)?;
        let spec = CronTaskSpec {
            name: name.into(),
            kind: ScheduleKind::Cron(parsed),
            callback: Arc::new(move || Box::pin(f())),
        };
        if self.inner.started.load(Ordering::SeqCst) {
            let handle = spawn_cron_task(spec, self.inner.shutdown_tx.subscribe());
            if let Ok(mut guard) = self.inner.handles.try_lock() {
                guard.push(handle);
            }
        } else {
            self.inner.specs.lock().unwrap().push(spec);
        }
        Ok(())
    }

    /// Start all registered scheduled tasks.
    pub fn start(&self) {
        if self
            .inner
            .started
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return;
        }
        let specs: Vec<CronTaskSpec> = self.inner.specs.lock().unwrap().drain(..).collect();
        let mut spawned = Vec::with_capacity(specs.len());
        for spec in specs {
            spawned.push(spawn_cron_task(spec, self.inner.shutdown_tx.subscribe()));
        }
        if let Ok(mut guard) = self.inner.handles.try_lock() {
            guard.extend(spawned);
        }
    }

    /// Gracefully stop all scheduled tasks and wait for them to exit.
    pub async fn shutdown(&self) {
        let _ = self.inner.shutdown_tx.send(true);
        let handles: Vec<JoinHandle<()>> = {
            let mut guard = self.inner.handles.lock().await;
            guard.drain(..).collect()
        };
        for h in handles {
            let _ = h.await;
        }
    }
}

fn spawn_cron_task(spec: CronTaskSpec, mut shutdown_rx: watch::Receiver<bool>) -> JoinHandle<()> {
    let _name = spec.name;
    tokio::spawn(async move {
        match spec.kind {
            ScheduleKind::Interval(interval) => {
                let mut ticker = tokio::time::interval(interval);
                // Consume immediate first tick so it waits `interval` before firing,
                // or fires on interval ticks cleanly.
                ticker.tick().await;
                loop {
                    tokio::select! {
                        biased;
                        _ = shutdown_rx.changed() => {
                            if *shutdown_rx.borrow() {
                                break;
                            }
                        }
                        _ = ticker.tick() => {
                            (spec.callback)().await;
                        }
                    }
                }
            }
            ScheduleKind::Cron(expr) => {
                let mut last_fired_minute: Option<u64> = None;
                let mut ticker = tokio::time::interval(Duration::from_secs(1));
                loop {
                    tokio::select! {
                        biased;
                        _ = shutdown_rx.changed() => {
                            if *shutdown_rx.borrow() {
                                break;
                            }
                        }
                        _ = ticker.tick() => {
                            let now_secs = SystemTime::now()
                                .duration_since(UNIX_EPOCH)
                                .unwrap_or_default()
                                .as_secs();
                            let minute_bucket = now_secs / 60;
                            if last_fired_minute != Some(minute_bucket) && expr.matches_unix(now_secs) {
                                last_fired_minute = Some(minute_bucket);
                                (spec.callback)().await;
                            }
                        }
                    }
                }
            }
        }
    })
}

/// Evaluate whether a 5-field UTC cron expression matches `unix_secs`.
pub fn matches_cron(expr: &str, unix_secs: u64) -> Result<bool, String> {
    let parsed = CronExpr::parse(expr)?;
    Ok(parsed.matches_unix(unix_secs))
}

#[derive(Debug, Clone)]
struct CronExpr {
    minutes: Vec<bool>, // 0..=59
    hours: Vec<bool>,   // 0..=23
    doms: Vec<bool>,    // 1..=31 (index 0 unused)
    months: Vec<bool>,  // 1..=12 (index 0 unused)
    dows: Vec<bool>,    // 0..=6 (0 = Sunday)
}

impl CronExpr {
    fn parse(expr: &str) -> Result<Self, String> {
        let parts: Vec<&str> = expr.split_whitespace().collect();
        if parts.len() != 5 {
            return Err(format!(
                "cron expression must have 5 fields, got {}",
                parts.len()
            ));
        }
        let minutes = parse_field(parts[0], 0, 59, false)?;
        let hours = parse_field(parts[1], 0, 23, false)?;
        let doms = parse_field(parts[2], 1, 31, false)?;
        let months = parse_field(parts[3], 1, 12, false)?;
        let dows = parse_field(parts[4], 0, 6, true)?;
        Ok(Self {
            minutes,
            hours,
            doms,
            months,
            dows,
        })
    }

    fn matches_unix(&self, unix_secs: u64) -> bool {
        let (minute, hour, dom, month, dow) = unix_to_utc_fields(unix_secs);
        self.minutes[minute as usize]
            && self.hours[hour as usize]
            && self.doms[dom as usize]
            && self.months[month as usize]
            && self.dows[dow as usize]
    }
}

fn parse_field(field: &str, min: usize, max: usize, is_dow: bool) -> Result<Vec<bool>, String> {
    let mut table = vec![false; max + 1];
    for part in field.split(',') {
        let (range_part, step) = if let Some((l, r)) = part.split_once('/') {
            let s = r
                .parse::<usize>()
                .map_err(|_| format!("invalid cron step '{r}'"))?;
            if s == 0 {
                return Err("cron step must be >= 1".to_string());
            }
            (l, s)
        } else {
            (part, 1)
        };

        let (start, end) = if range_part == "*" {
            (min, max)
        } else if let Some((a_str, b_str)) = range_part.split_once('-') {
            let a = parse_cron_num(a_str, min, max, is_dow)?;
            let b = parse_cron_num(b_str, min, max, is_dow)?;
            if a > b {
                return Err(format!("invalid cron range '{range_part}'"));
            }
            (a, b)
        } else {
            let v = parse_cron_num(range_part, min, max, is_dow)?;
            (v, v)
        };

        let mut cur = start;
        while cur <= end {
            table[cur] = true;
            cur += step;
        }
    }
    Ok(table)
}

fn parse_cron_num(s: &str, min: usize, max: usize, is_dow: bool) -> Result<usize, String> {
    let mut n = s
        .parse::<usize>()
        .map_err(|_| format!("invalid cron number '{s}'"))?;
    if is_dow && n == 7 {
        n = 0;
    }
    if n < min || n > max {
        return Err(format!("cron value {n} out of range {min}..={max}"));
    }
    Ok(n)
}

/// Howard Hinnant's civil-from-days algorithm: converts Unix seconds to UTC
/// `(minute, hour, day_of_month, month, day_of_week)` where Sunday = 0.
fn unix_to_utc_fields(unix_secs: u64) -> (u8, u8, u8, u8, u8) {
    let days = (unix_secs / 86_400) as i64;
    let rem = unix_secs % 86_400;
    let hour = (rem / 3_600) as u8;
    let minute = ((rem % 3_600) / 60) as u8;
    // 1970-01-01 was Thursday (4).
    let dow = ((days + 4).rem_euclid(7)) as u8;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u8;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u8;

    (minute, hour, d, m, dow)
}
