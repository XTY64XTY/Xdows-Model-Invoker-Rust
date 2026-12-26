use std::fmt;

/// The model variants exposed by the C# and native Xdows-Model invokers.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
#[repr(i32)]
pub enum ModelMode {
    /// Low-latency Flash inference.
    #[default]
    Flash = 0,
    /// Pro hybrid or stacking inference.
    Pro = 1,
    /// Flash-first adaptive inference that escalates uncertain files to Pro.
    Adaptive = 2,
}

impl ModelMode {
    /// Returns the stable integer representation used by the native ABI.
    pub const fn as_raw(self) -> i32 {
        self as i32
    }
}

impl fmt::Display for ModelMode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Flash => "Flash",
            Self::Pro => "Pro",
            Self::Adaptive => "Adaptive",
        })
    }
}
