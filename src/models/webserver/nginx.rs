//! Managed Nginx's deliberately small, injection-free configuration language.
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NginxSpec {
    pub server_name: String,
    pub listen: u16,
    pub root: Option<String>,
    pub proxy_pass: Option<String>,
    pub enabled: bool,
}

pub fn site_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && !value.starts_with('.')
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}
pub fn domain(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 253
        && value.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}
/// Paths are literal Nginx tokens, with no normalization of traversal or variables.
pub fn absolute_path(value: &str) -> bool {
    value.starts_with('/')
        && value.len() <= 1024
        && value != "/"
        && value[1..]
            .split('/')
            .all(|p| !p.is_empty() && p != "." && p != "..")
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.'))
}
fn proxy(value: &str) -> bool {
    if value.len() > 1024 {
        return false;
    }
    let Some(rest) = value
        .strip_prefix("http://")
        .or_else(|| value.strip_prefix("https://"))
    else {
        return false;
    };
    let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
    let host = if let Some((host, port)) = authority.split_once(':') {
        if !port.bytes().all(|b| b.is_ascii_digit())
            || port.parse::<u16>().ok().filter(|p| *p > 0).is_none()
        {
            return false;
        }
        host
    } else {
        authority
    };
    domain(host)
        && path.split('/').all(|p| p != "." && p != "..")
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b'~'))
}
impl NginxSpec {
    pub fn validate(&self) -> Result<(), String> {
        if !domain(&self.server_name) || self.listen == 0 {
            return Err("valid DNS server_name and nonzero listen port required".into());
        }
        match (&self.root, &self.proxy_pass) {
            (Some(root), None) if absolute_path(root) => Ok(()),
            (None, Some(url)) if proxy(url) => Ok(()),
            _ => Err(
                "exactly one safe absolute root or http(s) proxy_pass required; no extra_config"
                    .into(),
            ),
        }
    }
    pub fn spec_hash(&self) -> String {
        use crypto::{digest::Digest, sha2::Sha256};
        let mut hash = Sha256::new();
        hash.input(&serde_json::to_vec(self).expect("typed spec"));
        hash.result_str()
    }
    pub fn render(&self) -> Result<String, String> {
        self.validate()?;
        let mut text = format!("# RustPanel managed Nginx\nserver {{\n    listen {};\n    server_name {};\n    location = /.__rustpanel_health {{\n        allow 127.0.0.1;\n        deny all;\n        default_type text/plain;\n        return 200 \"{}\";\n    }}\n", self.listen,self.server_name,self.spec_hash());
        if !self.enabled {
            text.push_str("    location / { return 503; }\n");
        } else if let Some(root) = &self.root {
            text.push_str(&format!("    root {root};\n    disable_symlinks on;\n    index index.html;\n    location / {{ try_files $uri $uri/ =404; }}\n"));
        } else if let Some(proxy) = &self.proxy_pass {
            text.push_str(&format!("    location / {{\n        proxy_pass {proxy};\n        proxy_set_header Host $host;\n        proxy_set_header X-Real-IP $remote_addr;\n    }}\n"));
        }
        text.push_str("}\n");
        Ok(text)
    }
}
