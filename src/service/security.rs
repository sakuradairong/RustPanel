//! Required instance keys and a strictly selected JWT verification window.
use jsonwebtoken::{
    decode, decode_header, encode, Algorithm, DecodingKey, EncodingKey, Header, Validation,
};
use serde::{de::DeserializeOwned, Serialize};
use std::env;
use zeroize::Zeroizing;

pub struct SecurityKeys {
    pub signing: Zeroizing<String>,
    pub session: Zeroizing<Vec<u8>>,
    pub active_kid: String,
    previous: Option<(String, Zeroizing<String>)>,
}

fn optional(name: &str) -> Result<Option<String>, String> {
    match env::var(name) {
        Ok(value) => Ok(Some(value)),
        Err(env::VarError::NotPresent) => Ok(None),
        Err(_) => Err(format!("{name} must be valid UTF-8")),
    }
}
fn check_secret(value: &str, name: &str, min: usize) -> Result<(), String> {
    if value.len() < min || value.chars().any(char::is_whitespace) {
        return Err(format!(
            "{name} must contain at least {min} bytes without whitespace"
        ));
    }
    if matches!(
        value,
        "4e425cc46f42a4e01ee54a3a1e7db645e629621d"
            | "749d93ea30bf13e0b4a07d8f8fe5aa488b6c83fc886a266dd2c80590026f7b49"
    ) {
        return Err(format!("{name}: published legacy keys must be replaced"));
    }
    Ok(())
}
fn key_id(explicit: Option<String>, secret: &str) -> Result<String, String> {
    let id = explicit.unwrap_or_else(|| {
        let digest = openssl::sha::sha256(secret.as_bytes());
        format!(
            "sha256-{}",
            digest
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        )
    });
    if id.is_empty()
        || id.len() > 128
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    {
        return Err("JWT key IDs must be 1-128 ASCII letters, digits, '.', '_' or '-'".into());
    }
    Ok(id)
}
impl SecurityKeys {
    pub fn from_environment() -> Result<Self, String> {
        // Wrap each value immediately, including buffers on validation failure.
        let signing = Zeroizing::new(env::var("RP_SECRET_KEY").map_err(|_| {
            "RP_SECRET_KEY must be set to an instance-specific random key".to_owned()
        })?);
        let session =
            Zeroizing::new(env::var("RP_SESSION_KEY").map_err(|_| {
                "RP_SESSION_KEY must be set to an independent random key".to_owned()
            })?);
        let previous = optional("RP_SECRET_KEY_PREV")?.map(Zeroizing::new);
        Self::from_values(
            signing,
            session,
            optional("RP_SECRET_KEY_ID")?,
            previous,
            optional("RP_SECRET_KEY_PREV_ID")?,
        )
    }

    pub fn from_values(
        signing: Zeroizing<String>,
        session: Zeroizing<String>,
        active_id: Option<String>,
        previous: Option<Zeroizing<String>>,
        previous_id: Option<String>,
    ) -> Result<Self, String> {
        check_secret(&signing, "RP_SECRET_KEY", 32)?;
        check_secret(&session, "RP_SESSION_KEY", 64)?;
        if signing == session {
            return Err("RP_SECRET_KEY and RP_SESSION_KEY must be different".into());
        }
        let active_kid = key_id(active_id, &signing)?;
        let previous = match previous {
            Some(secret) => {
                check_secret(&secret, "RP_SECRET_KEY_PREV", 32)?;
                if secret == signing || secret == session {
                    return Err(
                        "RP_SECRET_KEY_PREV must differ from RP_SECRET_KEY and RP_SESSION_KEY"
                            .into(),
                    );
                }
                let kid = key_id(previous_id, &secret)?;
                if kid == active_kid {
                    return Err("RP_SECRET_KEY_PREV_ID must differ from active kid".into());
                }
                Some((kid, secret))
            }
            None if previous_id.is_some() => {
                return Err("RP_SECRET_KEY_PREV_ID requires RP_SECRET_KEY_PREV".into())
            }
            None => None,
        };
        Ok(Self {
            signing,
            session: Zeroizing::new(session.as_bytes().to_vec()),
            active_kid,
            previous,
        })
    }

    #[cfg(test)]
    fn validate(signing: String, session: String) -> Result<Self, String> {
        Self::from_values(
            Zeroizing::new(signing),
            Zeroizing::new(session),
            None,
            None,
            None,
        )
    }

    pub fn issue<T: Serialize>(&self, claims: &T) -> Result<String, jsonwebtoken::errors::Error> {
        let mut header = Header::new(Algorithm::HS256);
        header.kid = Some(self.active_kid.clone());
        encode(
            &header,
            claims,
            &EncodingKey::from_secret(self.signing.as_bytes()),
        )
    }

    pub fn verify<T: DeserializeOwned>(
        &self,
        token: &str,
    ) -> Result<T, jsonwebtoken::errors::Error> {
        use jsonwebtoken::errors::{Error, ErrorKind};
        let header = decode_header(token)?;
        if header.alg != Algorithm::HS256 {
            return Err(Error::from(ErrorKind::InvalidAlgorithm));
        }
        // Legacy no-kid tokens are verified ONLY with the active key, never trial-decoded.
        let secret = match header.kid.as_deref() {
            None => &self.signing,
            Some(kid) if kid == self.active_kid => &self.signing,
            Some(kid) => match &self.previous {
                Some((id, key)) if kid == id => key,
                _ => return Err(Error::from(ErrorKind::InvalidToken)),
            },
        };
        let mut validation = Validation::new(Algorithm::HS256);
        validation.leeway = 0;
        Ok(decode::<T>(
            token,
            &DecodingKey::from_secret(secret.as_bytes()),
            &validation,
        )?
        .claims)
    }
}

#[cfg(test)]
mod tests {
    use super::SecurityKeys;

    #[test]
    fn validates_lengths_without_exposing_key_values() {
        let secret = "short-private-value";
        let error = SecurityKeys::validate(secret.into(), "s".repeat(64))
            .err()
            .unwrap();
        assert!(error.contains("RP_SECRET_KEY"));
        assert!(!error.contains(secret));
        assert!(SecurityKeys::validate("j".repeat(32), "s".repeat(63)).is_err());
        assert!(SecurityKeys::validate("j".repeat(32), "s".repeat(64)).is_ok());
    }

    #[test]
    fn rejects_whitespace_duplicate_and_published_keys() {
        assert!(SecurityKeys::validate("j ".repeat(32), "s".repeat(64)).is_err());
        assert!(SecurityKeys::validate("j".repeat(64), "j".repeat(64)).is_err());
        assert!(SecurityKeys::validate(
            "4e425cc46f42a4e01ee54a3a1e7db645e629621d".into(),
            "s".repeat(64),
        )
        .is_err());
        assert!(SecurityKeys::validate(
            "j".repeat(32),
            "749d93ea30bf13e0b4a07d8f8fe5aa488b6c83fc886a266dd2c80590026f7b49".into(),
        )
        .is_err());
    }
}
