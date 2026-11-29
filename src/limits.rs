//! Process-wide, bounded admission. No per-request labels or persistent metric history.
use crate::errors::common::CommonError;
use serde::Deserialize;
use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex, OnceLock,
    },
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Quotas {
    pub max_queued_jobs: usize,
    pub max_password_tasks: usize,
    pub max_sse_connections: usize,
    pub max_sse_per_user: usize,
    pub sse_buffer_events: usize,
    pub sse_poll_ms: u64,
    pub max_audit_backlog: usize,
}
impl Default for Quotas {
    fn default() -> Self {
        Self {
            max_queued_jobs: 64,
            max_password_tasks: 2,
            max_sse_connections: 64,
            max_sse_per_user: 4,
            sse_buffer_events: 32,
            sse_poll_ms: 1000,
            max_audit_backlog: 10000,
        }
    }
}
impl Quotas {
    pub fn validate(&self) -> Result<(), &'static str> {
        if !(1..=10000).contains(&self.max_queued_jobs)
            || !(1..=64).contains(&self.max_password_tasks)
            || !(1..=4096).contains(&self.max_sse_connections)
            || !(1..=self.max_sse_connections).contains(&self.max_sse_per_user)
            || !(1..=1024).contains(&self.sse_buffer_events)
            || !(10..=2000).contains(&self.sse_poll_ms)
            || !(1..=1000000).contains(&self.max_audit_backlog)
        {
            return Err("quotas outside supported bounds");
        }
        Ok(())
    }
}
#[derive(Debug, Default)]
pub struct Metrics {
    pub requests_total: AtomicU64,
    pub request_duration_us_total: AtomicU64,
    pub lease_expired_total: AtomicU64,
    pub runner_rejected_total: AtomicU64,
    pub backup_failed_total: AtomicU64,
    pub sse_dropped_total: AtomicU64,
    pub overload_rejected_total: AtomicU64,
    pub queue_rejected_total: AtomicU64,
    pub password_rejected_total: AtomicU64,
    pub sse_rejected_total: AtomicU64,
    pub audit_rejected_total: AtomicU64,
}
pub fn increment(counter: &AtomicU64) {
    counter.fetch_add(1, Ordering::Relaxed);
}
pub fn read(counter: &AtomicU64) -> u64 {
    counter.load(Ordering::Relaxed)
}

#[derive(Debug)]
pub struct Runtime {
    pub quotas: Quotas,
    pub metrics: Metrics,
    passwords: Arc<Semaphore>,
    sse: Mutex<HashMap<i32, usize>>,
}
static GLOBAL: OnceLock<Arc<Runtime>> = OnceLock::new();
pub fn global() -> Arc<Runtime> {
    GLOBAL
        .get_or_init(|| Runtime::new(Quotas::default()).expect("default quotas"))
        .clone()
}
pub fn initialize(quotas: Quotas) -> Result<(), &'static str> {
    GLOBAL
        .set(Runtime::new(quotas)?)
        .map_err(|_| "quotas already initialized")
}
pub fn for_request(req: &actix_web::HttpRequest) -> Arc<Runtime> {
    req.app_data::<actix_web::web::Data<Runtime>>()
        .map(|d| d.clone().into_inner())
        .unwrap_or_else(global)
}
impl Runtime {
    pub fn new(quotas: Quotas) -> Result<Arc<Self>, &'static str> {
        quotas.validate()?;
        Ok(Arc::new(Self {
            passwords: Arc::new(Semaphore::new(quotas.max_password_tasks)),
            quotas,
            metrics: Metrics::default(),
            sse: Mutex::new(HashMap::new()),
        }))
    }
    pub fn reject(&self, counter: &AtomicU64) {
        increment(counter);
        increment(&self.metrics.overload_rejected_total);
    }
    /// Acquire before submitting blocking work; move the permit into the closure so
    /// cancelling the HTTP future cannot release capacity while Argon2 is still running.
    pub fn password_permit(&self) -> Result<OwnedSemaphorePermit, CommonError> {
        self.passwords.clone().try_acquire_owned().map_err(|_| {
            self.reject(&self.metrics.password_rejected_total);
            CommonError::TooManyRequests(
                "Password computation capacity reached; retry later".into(),
            )
        })
    }
    pub fn sse_permit(self: &Arc<Self>, user: i32) -> Result<SsePermit, CommonError> {
        let mut users = self.sse.lock().unwrap();
        if users.values().sum::<usize>() >= self.quotas.max_sse_connections
            || users.get(&user).copied().unwrap_or(0) >= self.quotas.max_sse_per_user
        {
            self.reject(&self.metrics.sse_rejected_total);
            return Err(CommonError::TooManyRequests(
                "SSE connection capacity reached; retry later".into(),
            ));
        }
        *users.entry(user).or_default() += 1;
        Ok(SsePermit {
            runtime: self.clone(),
            user,
        })
    }
    pub fn sse_active(&self) -> usize {
        self.sse.lock().unwrap().values().sum()
    }
}
pub struct SsePermit {
    runtime: Arc<Runtime>,
    user: i32,
}
impl Drop for SsePermit {
    fn drop(&mut self) {
        let mut users = self.runtime.sse.lock().unwrap();
        if let Some(n) = users.get_mut(&self.user) {
            *n -= 1;
            if *n == 0 {
                users.remove(&self.user);
            }
        }
    }
}
