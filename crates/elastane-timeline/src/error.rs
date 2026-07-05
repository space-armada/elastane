use thiserror::Error;

/// Alias for `Result<T, elastane_timeline::Error>`.
pub type Result<T> = std::result::Result<T, Error>;

/// Errors produced by `elastane-timeline`.
#[derive(Debug, Error)]
pub enum Error {
    /// An error propagated from elastane-core.
    #[error(transparent)]
    Core(#[from] elastane_core::Error),

    /// An error propagated from Grafeo.
    #[error(transparent)]
    Grafeo(#[from] grafeo::Error),

    /// JSON serialization or deserialization error.
    #[error(transparent)]
    Json(#[from] serde_json::Error),

    /// The epoch-to-timestamp map is empty.
    #[error("no epochs recorded in timestamp map")]
    EmptyTimestampMap,

    /// An unrecognized change action string was encountered.
    #[error("invalid change action: {0}")]
    InvalidAction(String),

    /// An unrecognized entity kind string was encountered.
    #[error("invalid entity kind: {0}")]
    InvalidEntityKind(String),

    /// A changelog query row had fewer columns than the fixed projection
    /// expects. Reconstructing the entry reads columns by position, so a short
    /// row is refused rather than indexed out of bounds.
    #[error("malformed changelog row: expected {expected} columns, got {actual}")]
    MalformedRow { expected: usize, actual: usize },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_timestamp_map_display() {
        let err = Error::EmptyTimestampMap;
        assert_eq!(err.to_string(), "no epochs recorded in timestamp map");
    }

    #[test]
    fn grafeo_error_converts() {
        let grafeo_err = grafeo::Error::Internal("test".to_string());
        let err: Error = grafeo_err.into();
        assert!(matches!(err, Error::Grafeo(_)));
    }

    #[test]
    fn core_error_converts() {
        let core_err = elastane_core::Error::LayerNotFound { id: "test".to_string() };
        let err: Error = core_err.into();
        assert!(matches!(err, Error::Core(_)));
    }
}
