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
define_id!(AvatarId);

impl AvatarId {
    /// Strict canonical format: `avt_` + 32 lowercase ASCII hex chars (length 36).
    /// Prevents path traversal, case collisions, and arbitrary filename probing.
    pub fn is_canonical(&self) -> bool {
        let bytes = self.0.as_bytes();
        bytes.len() == 36
            && bytes.starts_with(b"avt_")
            && bytes[4..]
                .iter()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    }

    /// Same-origin relative URL served through authenticated `GET /api/avatars/{avatar_id}`.
    /// Requires no third-party `external_media` consent and satisfies strict CSP `img-src 'self'`.
    pub fn public_url(&self) -> String {
        format!("/api/avatars/{}", self.0)
    }
}

impl InviteCode {
    /// Normalizes an invite code for case-insensitive matching (trimmed + uppercase).
    pub fn normalized(&self) -> Self {
        Self(self.0.trim().to_ascii_uppercase())
    }
}
