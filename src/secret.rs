//! A credential given on the command line or through the environment.

use std::fmt;

/// A string that no `{:?}` renders. There is no `Display` either: reading the
/// value takes an explicit [`Secret::expose`].
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(String);

impl Secret {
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
}
