//! Restricted privileged operations (RP-07 / RP-09).
//!
//! Panel execution dispatch fails closed when a socket runner is required.
pub mod action;
pub mod audited;
pub mod dispatch;
pub mod runner;
pub mod validate;

pub use action::{Action, SystemctlVerb};
pub use audited::{execute_audited, AuditedError};
pub use dispatch::execute;
pub use runner::{RunnerError, RunnerRequest, RunnerResult};

#[cfg(target_os = "linux")]
pub mod host;
#[cfg(target_os = "linux")]
pub mod journal;
#[cfg(target_os = "linux")]
pub mod nginx;
#[cfg(target_os = "linux")]
pub mod policy;
#[cfg(target_os = "linux")]
pub mod protocol;
#[cfg(target_os = "linux")]
mod secure_fs;
#[cfg(target_os = "linux")]
pub mod socket;

#[cfg(target_os = "linux")]
pub mod compose;
