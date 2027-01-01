//! Identifiers, in the forms the EIDO standard's text and NENA's sample use.
//!
//! The authoritative definitions live in NENA-STA-010 (i3), which this
//! project has not been checked against line by line; docs/GAPS.md, G-06.
//!
//! - An agency is identified by a domain name: `harlowcounty911.example`.
//! - An agent by `local-part@agency`: `d07@harlowcounty911.example`.
//! - An element (a system) by a host name: `cad.harlowcounty911.example`.
//! - An incident by `urn:emergency:uid:incidentid:<unique>:<element>`.
//! - Any other data component by
//!   `urn:emergency:uid:eidodatacomponent:<unique>:<agency>`.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IdError {
    #[error(
        "{0:?} is not a domain name (labels of ASCII letters, digits and hyphens, at least two)"
    )]
    Domain(String),
    #[error(
        "{0:?} is not usable as the unique part of an identifier (letters and digits only, not empty)"
    )]
    Unique(String),
    #[error("{0:?} is not usable as the local part of an agent identifier")]
    LocalPart(String),
    #[error("{0:?} is not a two-letter ISO 3166-1 alpha-2 country code (e.g. \"US\")")]
    Country(String),
}

fn is_domain(value: &str) -> bool {
    let labels: Vec<&str> = value.split('.').collect();
    value.len() <= 253
        && labels.len() >= 2
        && labels.iter().all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

macro_rules! domain_id {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
        #[serde(transparent)]
        pub struct $name(String);

        impl $name {
            /// Accepts any valid ASCII DNS domain name and normalizes it to lower case.
            pub fn new(value: impl Into<String>) -> Result<Self, IdError> {
                let value = value.into();
                if is_domain(&value) {
                    Ok(Self(value.to_ascii_lowercase()))
                } else {
                    Err(IdError::Domain(value))
                }
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let value = String::deserialize(deserializer)?;
                Self::new(value).map_err(serde::de::Error::custom)
            }
        }
    };
}

domain_id!(
    /// An agency: a PSAP, a fire department, a tow operator.
    AgencyId
);
domain_id!(
    /// A system that creates EIDOs, such as a CAD.
    ElementId
);

/// Two-letter uppercase ISO 3166-1 alpha-2 country code (`US`, `CA`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(transparent)]
pub struct CountryCode(String);

impl CountryCode {
    pub fn new(value: impl Into<String>) -> Result<Self, IdError> {
        let value = value.into();
        if value.len() == 2 && value.bytes().all(|b| b.is_ascii_uppercase()) {
            Ok(Self(value))
        } else {
            Err(IdError::Country(value))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for CountryCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for CountryCode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        Self::new(value).map_err(serde::de::Error::custom)
    }
}

/// The part of an identifier that makes it unique within its issuer: letters
/// and digits only, as the standard requires for data component identifiers.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Unique(String);

impl Unique {
    pub fn new(value: impl Into<String>) -> Result<Self, IdError> {
        let value = value.into();
        if !value.is_empty() && value.bytes().all(|b| b.is_ascii_alphanumeric()) {
            Ok(Self(value))
        } else {
            Err(IdError::Unique(value))
        }
    }

    /// Injective ASCII-alphanumeric encoding of a local CAD incident number
    /// into `[a-z0-9]+` so distinct local strings (e.g. `A-123`, `A1-23`,
    /// `A123`, `a-123`) can **never** collide:
    ///
    /// - ASCII digits `0..=9` and lowercase `a..=y` pass through verbatim.
    /// - Literal `'z'` encodes as `"zz"`.
    /// - Any other byte `b` (including uppercase `A..=Z` and punctuation like
    ///   `'-'`) encodes as `"z"` followed by two lowercase hex digits (`0..=9`,
    ///   `a..=f`). Because `'z'` is not a hex digit, the encoding is prefix-free
    ///   and strictly injective across all UTF-8 strings (`docs/GAPS.md`, G-06).
    pub fn from_local(text: &str) -> Result<Self, IdError> {
        if !text.chars().any(|c| c.is_ascii_alphanumeric()) {
            return Err(IdError::Unique(text.to_owned()));
        }
        let mut encoded = String::with_capacity(text.len());
        for &b in text.as_bytes() {
            match b {
                b'0'..=b'9' | b'a'..=b'y' => encoded.push(b as char),
                b'z' => encoded.push_str("zz"),
                other => {
                    use std::fmt::Write as _;
                    let _ = write!(encoded, "z{other:02x}");
                }
            }
        }
        Self::new(encoded)
    }

    /// Strictly injective ASCII-alphanumeric encoding of arbitrary bytes under
    /// an ASCII-alphanumeric `prefix` (e.g. `"res"`, `"disp"`, `"loc"`, `"note"`),
    /// using lowercase hexadecimal so even punctuation-only or non-ASCII local
    /// identifiers never collide and never fail `Unique::new`.
    pub fn from_bytes_hex(prefix: &str, bytes: &[u8]) -> Result<Self, IdError> {
        if prefix.is_empty()
            || !prefix.bytes().all(|b| b.is_ascii_alphanumeric())
            || bytes.is_empty()
        {
            return Err(IdError::Unique(prefix.to_owned()));
        }
        let mut encoded = String::with_capacity(prefix.len() + bytes.len() * 2);
        encoded.push_str(prefix);
        for &b in bytes {
            use std::fmt::Write as _;
            let _ = write!(encoded, "{b:02x}");
        }
        Self::new(encoded)
    }

    /// This value followed by `suffix`, which must itself be letters and digits.
    pub fn with_suffix(&self, suffix: &str) -> Result<Self, IdError> {
        Self::new(format!("{}{suffix}", self.0))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// An agent: a dispatcher, a responder, or an automated system acting as one.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AgentId {
    local: String,
    agency: AgencyId,
}

impl AgentId {
    pub fn new(local: &str, agency: &AgencyId) -> Result<Self, IdError> {
        let local = local.to_ascii_lowercase();
        let ok = !local.is_empty()
            && local.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'_')
            });
        if ok {
            Ok(Self {
                local,
                agency: agency.clone(),
            })
        } else {
            Err(IdError::LocalPart(local))
        }
    }

    /// Derives a safe agent identifier from an arbitrary CAD login or unit radio
    /// name such as `"Engine 41"` or `"DOMAIN\\jdoe"`. Runs of disallowed
    /// characters collapse to a single `-`, trimmed at the edges.
    pub fn from_local(text: &str, agency: &AgencyId) -> Result<Self, IdError> {
        let mut normalized = String::with_capacity(text.len());
        let mut last_sep = false;
        for ch in text.chars() {
            let c = ch.to_ascii_lowercase();
            if c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_') {
                normalized.push(c);
                last_sep = false;
            } else if !normalized.is_empty() && !last_sep {
                normalized.push('-');
                last_sep = true;
            }
        }
        let trimmed = normalized.trim_matches('-');
        if trimmed.is_empty() {
            return Err(IdError::LocalPart(text.to_owned()));
        }
        Self::new(trimmed, agency)
    }

    /// Injective unit-level role agent constructor (`docs/GAPS.md`, G-08 & G-46).
    ///
    /// Uses the reserved `unit-role-` prefix followed by lowercase hexadecimal
    /// encoding of the exact authorized unit identity bytes so distinct local
    /// unit IDs such as `"E 41"`, `"e-41"`, and `"E/41"` can NEVER collide.
    pub fn unit_role(raw_unit_id: &str, agency: &AgencyId) -> Result<Self, IdError> {
        if raw_unit_id.is_empty() {
            return Err(IdError::LocalPart(raw_unit_id.to_owned()));
        }
        let mut local = String::with_capacity("unit-role-".len() + raw_unit_id.len() * 2);
        local.push_str("unit-role-");
        for &b in raw_unit_id.as_bytes() {
            use std::fmt::Write as _;
            let _ = write!(local, "{b:02x}");
        }
        Self::new(&local, agency)
    }

    pub fn local(&self) -> &str {
        &self.local
    }

    pub fn agency(&self) -> &AgencyId {
        &self.agency
    }
}

impl fmt::Display for AgentId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}@{}", self.local, self.agency)
    }
}

/// `urn:emergency:uid:incidentid:<unique>:<element>`: the Incident Tracking
/// Identifier, which is the `$id` of the EIDO itself.
pub fn incident_tracking_id(unique: &Unique, element: &ElementId) -> String {
    format!("urn:emergency:uid:incidentid:{}:{element}", unique.as_str())
}

/// `urn:emergency:uid:eidodatacomponent:<unique>:<agency>`: the `$id` of a
/// data component that has no identifier of its own (section 2.1).
pub fn component_id(unique: &Unique, agency: &AgencyId) -> String {
    format!(
        "urn:emergency:uid:eidodatacomponent:{}:{agency}",
        unique.as_str()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domains_are_validated_and_normalized() {
        assert!(AgencyId::new("harlowcounty911.example").is_ok());
        assert_eq!(
            AgencyId::new("Harlow.Example").map(|id| id.to_string()),
            Ok("harlow.example".to_owned()),
            "DNS names are case-insensitive and normalize to lower case"
        );
        assert!(AgencyId::new("localhost").is_err(), "one label");
        assert!(AgencyId::new("-bad.example").is_err());
        assert!(AgencyId::new("has space.example").is_err());
    }

    #[test]
    fn country_codes_are_two_uppercase_letters() {
        assert!(CountryCode::new("US").is_ok());
        assert!(CountryCode::new("USA").is_err());
        assert!(CountryCode::new("us").is_err());
        assert!(CountryCode::new("").is_err());
    }

    #[test]
    fn agent_ids_sanitize_real_cad_names() -> Result<(), IdError> {
        let agency = AgencyId::new("riverbendfire.example")?;
        assert_eq!(
            AgentId::from_local("Engine 41", &agency)?.to_string(),
            "engine-41@riverbendfire.example"
        );
        assert_eq!(
            AgentId::from_local("DOMAIN\\jdoe", &agency)?.to_string(),
            "domain-jdoe@riverbendfire.example"
        );
        assert_eq!(
            AgentId::from_local("  RFD / E41  ", &agency)?.to_string(),
            "rfd-e41@riverbendfire.example"
        );
        assert!(AgentId::from_local("   ", &agency).is_err());

        // `AgentId::from_local` is lossy across case/punctuation, whereas
        // `AgentId::unit_role` is strictly injective across all inputs.
        assert_eq!(
            AgentId::from_local("E 41", &agency)?,
            AgentId::from_local("e-41", &agency)?
        );
        assert_eq!(
            AgentId::from_local("e-41", &agency)?,
            AgentId::from_local("E/41", &agency)?
        );
        let r1 = AgentId::unit_role("E 41", &agency)?;
        let r2 = AgentId::unit_role("e-41", &agency)?;
        let r3 = AgentId::unit_role("E/41", &agency)?;
        assert_ne!(r1, r2);
        assert_ne!(r2, r3);
        assert_ne!(r1, r3);
        assert!(r1.local().starts_with("unit-role-"));
        assert!(AgentId::unit_role("", &agency).is_err());
        Ok(())
    }

    #[test]
    fn identifiers_take_the_published_forms() -> Result<(), IdError> {
        let agency = AgencyId::new("harlowcounty911.example")?;
        let element = ElementId::new("cad.harlowcounty911.example")?;
        let unique = Unique::from_local("F2026-004417")?;
        assert_eq!(
            incident_tracking_id(&unique, &element),
            "urn:emergency:uid:incidentid:z462026z2d004417:cad.harlowcounty911.example"
        );
        assert_eq!(
            component_id(&unique.with_suffix("loc1")?, &agency),
            "urn:emergency:uid:eidodatacomponent:z462026z2d004417loc1:harlowcounty911.example"
        );

        // Injective encoding guarantees zero collisions across punctuation/case variants.
        assert_eq!(Unique::from_local("a123")?.as_str(), "a123");
        assert_eq!(Unique::from_local("z123")?.as_str(), "zz123");
        assert_eq!(Unique::from_local("A-123")?.as_str(), "z41z2d123");
        assert_eq!(Unique::from_local("A1-23")?.as_str(), "z411z2d23");
        assert_ne!(Unique::from_local("A-123")?, Unique::from_local("A1-23")?);
        assert_ne!(Unique::from_local("A-123")?, Unique::from_local("a-123")?);

        assert_eq!(
            AgentId::new("D07", &agency)?.to_string(),
            "d07@harlowcounty911.example"
        );
        Ok(())
    }

    #[test]
    fn unique_parts_are_letters_and_digits_only() {
        assert!(Unique::new("a56e556d871").is_ok());
        assert!(Unique::new("has-hyphen").is_err());
        assert!(Unique::new("").is_err());
        assert!(Unique::from_local("---").is_err());
    }
}
