//! Whitelisted privileged actions. Unknown IDs are rejected at the runner boundary.
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SystemctlVerb {
    Start,
    Stop,
    Restart,
    Status,
    ListUnits,
}

impl SystemctlVerb {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Start => "start",
            Self::Stop => "stop",
            Self::Restart => "restart",
            Self::Status => "status",
            Self::ListUnits => "list-units",
        }
    }
}

/// Enumerated host actions the privileged runner will execute.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Action {
    Compose {
        project: String,
        verb: crate::compose::ComposeVerb,
        spec: crate::compose::ComposeSpec,
        secret: Option<crate::secrets::SecretRecord>,
    },
    NginxPublish {
        site: String,
        spec: crate::models::webserver::nginx::NginxSpec,
    },
    IptablesList,
    UfwStatus,
    /// Append a rule: chain + already-tokenized arguments (never a shell string).
    IptablesAppend {
        chain: String,
        args: Vec<String>,
    },
    IptablesDelete {
        chain: String,
        num: i32,
    },
    IptablesAllowPort {
        port: u16,
        protocol: String,
        jump: String,
    },
    Systemctl {
        verb: SystemctlVerb,
        unit: Option<String>,
    },
}

impl Action {
    pub fn resource(&self) -> String {
        match self {
            Self::Compose { project, .. } => format!("compose:{project}"),
            Self::NginxPublish { site, .. } => format!("nginx:{site}"),
            Self::Systemctl {
                unit: Some(unit), ..
            } => format!("service:{unit}"),
            Self::Systemctl { .. } => "services".into(),
            _ => "firewall".into(),
        }
    }

    pub fn id(&self) -> &'static str {
        match self {
            Self::Compose { verb, .. } => match verb {
                crate::compose::ComposeVerb::Validate => "compose.validate",
                crate::compose::ComposeVerb::Deploy => "compose.deploy",
                crate::compose::ComposeVerb::Stop => "compose.stop",
                crate::compose::ComposeVerb::HealthCheck => "compose.health_check",
            },
            Self::NginxPublish { .. } => "nginx.publish",
            Self::IptablesList => "iptables.list",
            Self::UfwStatus => "ufw.status",
            Self::IptablesAppend { .. } => "iptables.append",
            Self::IptablesDelete { .. } => "iptables.delete",
            Self::IptablesAllowPort { .. } => "iptables.allow_port",
            Self::Systemctl { verb, .. } => match verb {
                SystemctlVerb::Start => "systemctl.start",
                SystemctlVerb::Stop => "systemctl.stop",
                SystemctlVerb::Restart => "systemctl.restart",
                SystemctlVerb::Status => "systemctl.status",
                SystemctlVerb::ListUnits => "systemctl.list_units",
            },
        }
    }

    /// Default wall-clock timeout for this action.
    pub fn timeout_ms(&self) -> u64 {
        match self {
            Self::Compose { .. } | Self::NginxPublish { .. } => 60_000,
            Self::Systemctl {
                verb: SystemctlVerb::Start | SystemctlVerb::Stop | SystemctlVerb::Restart,
                ..
            } => 60_000,
            Self::Systemctl { .. } => 30_000,
            _ => 15_000,
        }
    }

    /// Max combined stdout+stderr bytes retained.
    pub fn output_limit(&self) -> usize {
        match self {
            Self::IptablesList
            | Self::Systemctl {
                verb: SystemctlVerb::ListUnits,
                ..
            } => 512 * 1024,
            Self::Systemctl {
                verb: SystemctlVerb::Status,
                ..
            } => 256 * 1024,
            _ => 64 * 1024,
        }
    }
}
