//! Where xtask writes and what an I/O error says.

use std::path::{Path, PathBuf};

/// `docs/book/src/generated`, where `cargo xtask docs` writes the pages it generates.
pub(crate) fn generated_dir(root: &Path) -> PathBuf {
    root.join("docs").join("book").join("src").join("generated")
}

/// An I/O error, prefixed with the path it is about.
pub(crate) fn io_error(path: &Path) -> impl Fn(std::io::Error) -> String + '_ {
    move |e| format!("{}: {e}", path.display())
}
