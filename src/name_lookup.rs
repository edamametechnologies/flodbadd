//! Who is asked for the names of the addresses seen in network sessions.
//!
//! A session's own TLS ClientHello and the DNS answers the capture observes
//! name most destinations without asking anybody. For the other addresses the
//! capture's resolver (`resolver`, with the packet capture) makes a reverse
//! lookup, and this setting says where it goes. Always compiled: the
//! applications that keep the setting are built without the capture.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

/// Where the reverse lookups of the addresses seen in sessions go.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NameLookup {
    /// Three public DNS services: Google, then Cloudflare, then Quad9.
    #[default]
    Public,
    /// The resolvers the computer is set to use, and no others. While they
    /// cannot be read nobody is asked: the public services never stand in.
    System,
    /// Nobody. Names come from what the capture observes only.
    None,
}

impl NameLookup {
    /// Every value, in the order a screen or a help text lists them.
    pub const ALL: [NameLookup; 3] = [NameLookup::Public, NameLookup::System, NameLookup::None];

    /// The name of the value on the wire, in a policy and on a command line.
    pub fn as_str(self) -> &'static str {
        match self {
            NameLookup::Public => "public",
            NameLookup::System => "system",
            NameLookup::None => "none",
        }
    }
}

impl fmt::Display for NameLookup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for NameLookup {
    type Err = String;

    /// Letter case and surrounding blanks do not count. Anything else is an
    /// error, never a value the caller did not write.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let wanted = text.trim();
        NameLookup::ALL
            .into_iter()
            .find(|value| wanted.eq_ignore_ascii_case(value.as_str()))
            .ok_or_else(|| format!("'{wanted}' is not one of public, system, none"))
    }
}

/// What a capture does about names now.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NameLookupStatus {
    /// The value in force.
    pub lookup: NameLookup,
    /// With `system`, the computer's resolvers as they read now.
    pub system_servers: Vec<String>,
    /// With `system`, why the computer's resolvers cannot be read; empty when
    /// they can. Nobody is asked meanwhile.
    pub system_error: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The names are the wire's, the policy's and the command line's: they
    /// do not change, and nothing else reads as one of them.
    #[test]
    fn a_value_is_written_and_read_by_its_name() {
        for (value, name) in [
            (NameLookup::Public, "public"),
            (NameLookup::System, "system"),
            (NameLookup::None, "none"),
        ] {
            assert_eq!(value.to_string(), name);
            assert_eq!(name.parse(), Ok(value));
            assert_eq!(serde_json::to_value(value).unwrap(), name);
            assert_eq!(
                serde_json::from_value::<NameLookup>(name.into()).unwrap(),
                value
            );
        }
        assert_eq!(" System ".parse(), Ok(NameLookup::System));
        assert_eq!(NameLookup::default(), NameLookup::Public);
        for other in ["", "off", "publics", "google"] {
            assert!(other.parse::<NameLookup>().is_err(), "{other}");
        }
    }
}
