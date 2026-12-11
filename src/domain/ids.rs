use std::fmt;

use serde::{Deserialize, Serialize};

macro_rules! define_id {
    ($name:ident) => {
        #[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(String);

        impl $name {
            pub fn new(value: impl Into<String>) -> Self {
                Self(value.into())
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }

            /// Returns true if the identifier is non-empty, bounded in length, and
            /// contains only canonical identifier characters (ASCII alphanumeric, `-`, `_`).
            pub fn is_valid(&self) -> bool {
                !self.0.is_empty()
                    && self.0.len() <= 128
                    && self
                        .0
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl From<String> for $name {
            fn from(value: String) -> Self {
                Self(value)
            }
        }

        impl From<&str> for $name {
            fn from(value: &str) -> Self {
                Self(value.to_owned())
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }
    };
}

define_id!(UserId);
define_id!(GroupId);
define_id!(PresentId);
define_id!(ManagedPersonId);
define_id!(SubgroupId);
define_id!(SessionId);
define_id!(InviteCode);
define_id!(MailActivityId);
define_id!(PendingMemberId);

impl InviteCode {
    /// Normalizes an invite code for case-insensitive matching (trimmed + uppercase).
    pub fn normalized(&self) -> Self {
        Self(self.0.trim().to_ascii_uppercase())
    }
}
