//! `/attach/{key}`: download an attachment URL the way a send would, so it can be checked.

use super::super::Server;
use super::super::api::types::{self, AttachRefusedReason as Reason, AttachRefusedSetting as Setting};
use super::super::call::{Call, Fault};
use super::super::filters::{self, Refusal};

/// Where the documentation explains refused attachment addresses.
const HELP: &str = "https://appriseit.com/api/deployment/#blocked-attachment-addresses";

impl Server {
    /// The file, or `424` with why it could not be downloaded.
    pub(crate) async fn preview_attachment(
        &self,
        call: &Call<'_>,
        key: &str,
        url: &str,
    ) -> Result<Result<mercurio::Attachment, types::AttachRefused>, Fault> {
        self.require_stateful(call)?;
        self.require_key(call, key, false).await?;
        match self.store.get(key).await {
            Ok(Some(_)) => {}
            Ok(None) => return Err(call.fail(Fault::new(404, "There was no configuration found"))),
            Err(()) => return Err(call.fail(Fault::new(500, "An error occurred accessing configuration"))),
        }
        let refused = |error: String, why: Option<(Reason, Setting)>| {
            let mut r = types::AttachRefused::new(error.clone(), vec![error]);
            if let Some((reason, setting)) = why {
                (r.reason, r.setting, r.help) = (Some(reason), Some(setting), HELP.try_into().ok());
            }
            Ok(Err(r))
        };
        if self.s.attach_size == 0 {
            return refused("Attachment support has been disabled".into(), None);
        }
        let lower = url.to_ascii_lowercase();
        if !(lower.starts_with("http://") || lower.starts_with("https://")) {
            return refused("Failed to load attachment 1 (not web request)".into(), None);
        }
        if let Some(r) = self.s.preview_urls.refusal(url) {
            let why = match r {
                Refusal::Internal if self.s.attach_urls.blocks_internal() => {
                    (Reason::Internal, Setting::AppriseAttachRejectUrl)
                }
                Refusal::Internal => (Reason::Internal, Setting::AppriseAttachPreviewInternal),
                Refusal::Deny => (Reason::Rules, Setting::AppriseAttachRejectUrl),
                Refusal::Allow => (Reason::Rules, Setting::AppriseAttachAllowUrl),
            };
            return refused("Denied attachment 1 (blocked web request)".into(), Some(why));
        }
        let Ok(source) = mercurio::attachment::AttachSource::parse(url) else {
            return refused("Failed to parse attachment 1 URL".into(), None);
        };
        let allowed = |u: &str| self.s.preview_urls.allowed(u);
        let transport = filters::Guarded { inner: self.transport.as_ref(), allowed: &allowed };
        let asset = mercurio::Asset { attachment_max_size: self.s.attach_size, ..mercurio::Asset::default() };
        match source.load_async(&transport, &asset).await {
            Ok(a) => Ok(Ok(a)),
            Err(e) => refused(format!("Failed to retrieve attachment 1: {e}"), None),
        }
    }
}

/// apprise-api passes on only one plain type, without anything after its `;`.
pub(super) fn plain_mime(mime: &str) -> String {
    let t = mime.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    let part = |s: &str| {
        s.len() <= 127
            && s.bytes().next().is_some_and(|c| c.is_ascii_alphanumeric())
            && s.bytes().all(|c| c.is_ascii_alphanumeric() || b"!#$&^_.+-".contains(&c))
    };
    let plain = t.split_once('/').is_some_and(|(a, b)| part(a) && part(b));
    if plain { t } else { "application/octet-stream".into() }
}

/// The file name as apprise-api sends it: URL-encoded, keeping `/`.
pub(super) fn quote(name: &str) -> String {
    name.bytes()
        .map(|b| match b {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_' | b'.' | b'-' | b'~' | b'/' => char::from(b).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{plain_mime, quote};

    #[test]
    fn file_names_are_url_encoded() {
        assert_eq!(quote("a b/ü.txt"), "a%20b/%C3%BC.txt");
    }

    #[test]
    fn only_a_plain_type_is_passed_on() {
        assert_eq!(plain_mime("Text/Plain; charset=utf-8"), "text/plain");
        assert_eq!(plain_mime("text/plain, text/html"), "application/octet-stream");
        assert_eq!(plain_mime(""), "application/octet-stream");
        assert_eq!(plain_mime("+x/y"), "application/octet-stream");
    }
}
