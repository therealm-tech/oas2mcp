//! A credential given on the command line or through the environment.

use std::path::Path;
use std::{fmt, fs};

use anyhow::{Context as _, bail};

/// A string that no `{:?}` renders. There is no `Display` either: reading the
/// value takes an explicit [`Secret::expose`].
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(String);

impl Secret {
    /// Read the secret from `path`, without the newline an editor or `echo`
    /// leaves at the end.
    pub fn from_file(path: &Path) -> anyhow::Result<Self> {
        let content =
            fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        let value = content.trim_end_matches(['\r', '\n']);
        if value.is_empty() {
            bail!("{} is empty", path.display());
        }
        Ok(Self(value.to_owned()))
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl From<&str> for Secret {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_does_not_render_the_value() {
        let secret = Secret::from("hunter2");

        let rendered = format!("{secret:?}");

        assert_eq!(rendered, "[redacted]");
    }

    fn secret_file(name: &str, content: &str) -> std::path::PathBuf {
        let path =
            std::env::temp_dir().join(format!("oas2mcp-secret-{name}-{}", std::process::id()));
        fs::write(&path, content).expect("write temp file");
        path
    }

    #[test]
    fn a_file_is_read_without_its_trailing_newline() {
        let path = secret_file("newline", " hunter2 \r\n");

        let secret = Secret::from_file(&path);

        assert_eq!(secret.expect("a readable file").expose(), " hunter2 ");
    }

    #[test]
    fn an_empty_file_is_refused() {
        let path = secret_file("empty", "\n");

        let error = Secret::from_file(&path).expect_err("no secret in there");

        assert!(format!("{error:#}").contains("is empty"), "{error:#}");
    }
}
