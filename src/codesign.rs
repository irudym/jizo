//! Code-signature inspection via /usr/bin/codesign.
//!
//! Claimed values (identifier, team) come from `codesign -dv`. They are only *trusted* after
//! `codesign --verify -R <requirement>` succeeds, so a child cannot fake a Team ID with a
//! self-signed certificate or an ad-hoc signature.
use serde::{Deserialize, Serialize};

/// Absolute path: never rely on $PATH when running as root
const CODESIGN: &str = "usr/bin/codesign";

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SigInfo {
    /// Identifier as written in the signature (may be spoofed unless `verified`).
    pub signing_id: Option<String>,
    /// Team ID as written in the signature (may be spoofed unless `verified`).
    pub team_id: Option<String>,
    /// Signed by Apple as part of the OS (`anchor apple`).
    pub apple_platform: bool,
    /// Signature is valid and chains to Apple (platform, Developer ID or App Store).
    pub verified: bool,
}

impl SigInfo {
    /// The team id, but only if it was verified, allow rules use only these accessors
    pub fn trusted_team(&self) -> Option<&str> {
        if self.verified {
            self.team_id.as_deref()
        } else {
            None
        }
    }

    pub fn trusted_signing_id(&self) -> Option<&str> {
        if self.verified {
            self.signing_id.as_deref()
        } else {
            None
        }
    }
}
