//! Config IDs: which are valid.

/// Config IDs: 1 to 128 letters, digits, `_` or `-`, as the spec's `Key` pattern says.
pub(super) fn valid_key(key: &str) -> bool {
    super::api::types::Key::try_from(key.to_owned()).is_ok()
}
pub(super) const MISSING_KEY: &str = "A configuration ID is required (URL path or X-Apprise-Config-ID header)";
pub(super) const INVALID_KEY_HEADER: &str = "The X-Apprise-Config-ID header provided is invalid";
