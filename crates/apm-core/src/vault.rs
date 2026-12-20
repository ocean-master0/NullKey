//! Re-export session types cleanly under `vault` namespace as well.

pub use crate::auth::{
    AuthAttemptTracker, VaultSession, load_or_create_pepper, login_backoff_seconds,
};
