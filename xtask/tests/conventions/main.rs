//! The code conventions in CONTRIBUTING that a test can check, read from the sources with `syn`, in one binary.

#![expect(clippy::unwrap_used, reason = "a test fails loudly")]

mod duplicates;
mod paths;
mod support;
