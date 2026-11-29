//! Restricted privileged operations (RP-07 / RP-09).
//!
//! The audited in-process executor remains for panel compatibility. Linux also
//! provides a standalone socket runner with server policy and durable fencing.
//! Migrating panel routes and deployment permissions belongs to slice #2.
pub mod action;
pub mod audited;
pub mod runner;
pub mod validate;

pub use action::{Action, SystemctlVerb};
pub use audited::{execute_audited, AuditedError};
pub use runner::{execute, RunnerError, RunnerRequest, RunnerResult};

#[cfg(target_os = "linux")]
pub mod host;
#[cfg(target_os = "linux")]
pub mod journal;
#[cfg(target_os = "linux")]
pub mod policy;
#[cfg(target_os = "linux")]
pub mod protocol;
#[cfg(target_os = "linux")]
mod secure_fs;
#[cfg(target_os = "linux")]
pub mod socket;
