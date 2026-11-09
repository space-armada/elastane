use thiserror::Error;

/// Alias for `Result<T, elastane_engine::Error>`.
pub type Result<T> = std::result::Result<T, Error>;

/// Renders the lock-holder PID of [`Error::LockHeld`] as a trailing clause,
/// or nothing when the holder could not be identified.
///
/// The comparison against our own PID is deliberate. `flock` treats two open
/// handles inside one process as distinct owners, so a slug can block on a
/// lock it already holds. That is a different bug from two processes racing,
/// and an operator reading the message should not have to work it out.
fn lock_holder_suffix(holder: Option<u32>) -> String {
    match holder {
        Some(pid) if pid == std::process::id() => format!(" (held by this process, pid {pid})"),
        Some(pid) => format!(" (held by pid {pid})"),
        None => String::new(),
    }
}

/// Renders [`Error::AuditEntriesPending`], saying when the entries are copied.
fn audit_pending_text(layer_id: &str, fenced: bool, before_write: bool, cause: &str) -> String {
    let when = if fenced {
        "Stop the server and start it again to copy them"
    } else {
        "They are copied at the next server start or the next write to this layer"
    };
    if before_write {
        format!(
            "layer `{layer_id}` holds audit entries from an earlier write that are not copied to the timeline yet, so \
             this write was refused and nothing was written. {when}: {cause}"
        )
    } else {
        format!("the write is durable, but its audit entries for layer `{layer_id}` remain pending. {when}: {cause}")
    }
}

/// Errors produced by `elastane-engine`.
#[derive(Debug, Error)]
pub enum Error {
    #[error("sync state serialization failed: {0}")]
    SyncState(#[from] serde_json::Error),
    /// An error propagated from `elastane-core`.
    #[error(transparent)]
    Core(#[from] elastane_core::Error),

    /// An error propagated from `elastane-timeline`.
    #[error(transparent)]
    Timeline(#[from] elastane_timeline::Error),

    /// An error propagated from reqwest.
    #[error(transparent)]
    Transport(#[from] reqwest::Error),

    /// The requested layer was not found in the stack.
    #[error("layer not found in stack: {id}")]
    LayerNotFound { id: String },

    /// The transfer direction is invalid for the requested operation.
    #[error("invalid transfer direction: {reason}")]
    InvalidTransferDirection { reason: String },

    /// The node to be transferred was not found in the source layer.
    #[error("node not found in source layer: canonical_id={canonical_id}, layer={layer_id}")]
    NodeNotFound { canonical_id: String, layer_id: String },

    /// An `accept` verdict named a `RELATES_TO` relation that does not exist.
    #[error("relation not found: {source_canonical_id} -[{relation_type}]-> {target_canonical_id} in layer={layer_id}")]
    RelationNotFound {
        source_canonical_id: String,
        relation_type: String,
        target_canonical_id: String,
        layer_id: String,
    },

    /// An entity-merge operation was requested with invalid arguments (e.g.
    /// merging a node with itself). Distinct from [`NodeNotFound`](Self::NodeNotFound),
    /// which covers a merge endpoint that is missing or already retired.
    #[error("invalid merge: {reason}")]
    InvalidMerge { reason: String },

    /// Failed to create the project database directory.
    #[error("failed to create database directory `{path}`: {reason}")]
    DirectoryCreationFailed { path: String, reason: String },

    /// Another process holds the advisory file lock on the project directory.
    ///
    /// `holder` is the PID stamped into the lock file by whoever owns it, when
    /// one could be read. It is best-effort: an owner that has taken the lock
    /// but not yet written its PID leaves the file empty, so `None` means "not
    /// known", never "nobody".
    #[error("another process holds the lock on `{path}`{}", lock_holder_suffix(*holder))]
    LockHeld { path: String, holder: Option<u32> },

    /// Failed to set up the advisory file lock on the project directory.
    ///
    /// Distinct from [`LockHeld`](Self::LockHeld): this variant covers
    /// failure to create the lock file or non-`WouldBlock` errors returned
    /// by `try_lock_exclusive` (filesystem permissions, invalid descriptor,
    /// etc.).
    #[error("failed to acquire lock on `{path}`: {reason}")]
    LockAcquisitionFailed { path: String, reason: String },

    /// Failed to open a per-layer or timeline database.
    #[error("failed to open database at `{path}`: {reason}")]
    DatabaseOpenFailed { path: String, reason: String },

    /// A layer database with this ID is already managed.
    #[error("layer already exists in database manager: {id}")]
    LayerAlreadyExists { id: String },

    /// A layer database path resolved outside the project base directory.
    #[error("path containment violation: `{resolved}` is not within `{base_dir}`")]
    PathContainmentViolation { resolved: String, base_dir: String },

    /// A layer was not found in the database manager despite being registered.
    #[error("layer `{id}` is not registered in the registry")]
    LayerNotRegistered { id: String },

    /// The get-or-create seam found a layer that is not the principal's own
    /// identity-tier layer.
    ///
    /// The seam resolves by ID alone. A layer in another tier, or with other
    /// selectors, under an identity's ID means the registry and the identity
    /// convention disagree. Writing there would land in the wrong layer.
    #[error(
        "layer `{id}` is registered in tier `{found_tier}` with selectors {found_selectors}, but the writable-layer \
         seam expects identity tier `{expected_tier}` with selectors {expected_selectors}"
    )]
    NotAnIdentityLayer {
        id: String,
        found_tier: String,
        found_selectors: String,
        expected_tier: String,
        expected_selectors: String,
    },

    /// A removed layer's database file could not be deleted or set aside.
    #[error("failed to remove layer file `{path}`: {reason}")]
    LayerFileRemoval { path: String, reason: String },

    /// A shared-layer request is malformed or targets a tier it must not.
    #[error("invalid shared-layer request: {reason}")]
    SharedLayerInvalid { reason: String },

    /// A shared-layer request conflicts with the registry's current state.
    #[error("shared-layer request refused: {reason}")]
    SharedLayerConflict { reason: String },

    /// The request would fire the one-way tier lock and was not confirmed.
    #[error("confirmation required: {reason}")]
    ConfirmationRequired { reason: String },

    /// A registry-dependent method was called without a loaded registry.
    #[error("registry not loaded; use open_with_registry()")]
    RegistryNotLoaded,

    /// A sync operation was requested with invalid source/target endpoints.
    #[error("invalid sync endpoints: {reason}")]
    InvalidSyncEndpoints { reason: String },

    /// Stored sync state is inconsistent with the source timeline.
    #[error("invalid sync cursor: {reason}")]
    InvalidSyncCursor { reason: String },

    /// A database directory has no locked tier hierarchy.
    #[error("database `{path}` has no locked tier hierarchy")]
    UninitializedDatabase { path: String },

    /// A remote sync peer returned an unsuccessful HTTP status.
    #[error("remote sync request to `{url}` failed with status {status}: {body}")]
    RemoteSyncRequestFailed { url: String, status: u16, body: String },

    /// A configured remote sync endpoint was invalid.
    #[error("invalid remote sync endpoint `{endpoint}`: {reason}")]
    InvalidRemoteEndpoint { endpoint: String, reason: String },

    /// Context tree is required but not configured on the LayerStack.
    #[error("context tree not configured on LayerStack")]
    ContextTreeNotConfigured,

    /// The trigger layer has no parent in the context tree (root layer).
    #[error("layer `{id}` has no parent in the context tree")]
    NoParentLayer { id: String },

    /// The agreeing layers have no shared ancestor in the context tree.
    #[error("no shared ancestor for agreeing layers on canonical_id={canonical_id}")]
    NoSharedAncestor { canonical_id: String },

    /// LLM synthesis was requested but no ContentSynthesizer was provided.
    #[error("LLM synthesis strategy requires a ContentSynthesizer but none was provided")]
    SynthesizerRequired,

    /// Consensus was asked to promote an ID that belongs to a page. Pages move between layers as a unit, never one
    /// section at a time, so no consensus path accepts these IDs.
    #[error("`{canonical_id}` is a page-owned ID and is never promoted by consensus: {guidance}")]
    PageOwnedId {
        canonical_id: String,
        guidance: &'static str,
    },

    /// An operation on one node was refused because the node belongs to a page. The page tools move and revive a page as a
    /// unit, so no single-node path accepts these IDs.
    #[error("cannot {operation} `{canonical_id}`: it is a page-owned ID. Instead, {remedy}")]
    PageOwnedOperation {
        canonical_id: String,
        /// The refused verb, such as `internalize` or `revive`.
        operation: &'static str,
        remedy: &'static str,
    },

    /// A write was made on a stack that audits its writes but holds no timeline to record them in.
    #[error(
        "`{operation}` on layer `{layer_id}` would write with no audit record: this stack is {mode} but has no \
         timeline. Build the stack through the database manager, or through its unaudited constructor with a reason \
         when the write is exempt"
    )]
    AuditUnavailable {
        operation: String,
        layer_id: String,
        mode: &'static str,
    },

    /// A write on an audited stack was made outside a write transaction.
    #[error(
        "`{operation}` on layer `{layer_id}` was made outside a write transaction: this stack is {mode}, and only a \
         transaction commits an audit entry with its data. Begin one with `begin_write`, or build the stack through \
         its unaudited constructor with a reason when the write is exempt"
    )]
    AuditOutsideTransaction {
        operation: String,
        layer_id: String,
        mode: &'static str,
    },

    /// An edge write changed an edge whose source has no live copy to carry the audit entry.
    #[error(
        "the `{edge_type}` edge from `{canonical_id}` in layer `{layer_id}` cannot be recorded: the source has no live \
         copy, so no entry could carry its state. Rewrite an edge on a retired source with \
         `rewrite_retired_source_edge`"
    )]
    EdgeSourceNotLive {
        layer_id: String,
        canonical_id: String,
        edge_type: String,
    },

    /// The retired-source edge rewrite was asked to touch a source that has a live copy.
    #[error(
        "`rewrite_retired_source_edge` refuses `{canonical_id}` in layer `{layer_id}`: the source has a live copy, and \
         a rewrite of its edges is a change a reader sees. Use `insert_edge` or `remove_edge` so the change is recorded"
    )]
    LiveSourceEdgeRewrite { layer_id: String, canonical_id: String },

    /// A named per-write method was asked for an edge it does not serve.
    #[error("`{method}` does not write the `{edge_type}` edge to `{target}`: {reason}. Use {instead}")]
    EdgeNotServed {
        method: &'static str,
        edge_type: String,
        target: String,
        reason: &'static str,
        instead: &'static str,
    },

    /// A named per-write method was called on a stack whose audit mode it does not serve.
    #[error(
        "`{method}` needs {required} stack but this one is {mode}: {reason}. Build the stack through the database \
         manager's {required} constructor"
    )]
    WrongAuditMode {
        method: &'static str,
        required: &'static str,
        mode: &'static str,
        reason: &'static str,
    },

    /// A rematerialization step reported no quorum for a consensus that was already decided.
    #[error(
        "rematerializing `{canonical_id}` in layer `{layer_id}` found no quorum for a decided consensus: the layers \
         changed during the call. Run the rematerialization again"
    )]
    RematerializationRaced { canonical_id: String, layer_id: String },

    /// A named per-write method was asked to write a key it does not serve.
    #[error("`{method}` does not write the key `{key}`: {reason}. Use {instead}")]
    KeyNotServed {
        method: &'static str,
        key: String,
        reason: &'static str,
        instead: &'static str,
    },

    /// A write transaction on one layer was asked to write another layer.
    #[error(
        "write transaction on layer `{transaction_layer}` cannot write layer `{target_layer}`: a transaction covers \
         one layer and files its audit entries there. Commit this transaction and begin one on `{target_layer}`"
    )]
    WrongTransactionLayer {
        transaction_layer: String,
        target_layer: String,
    },

    /// Audit entries could not be copied to the timeline. A write that committed leaves its own entries pending. A
    /// write that has not begun finds an earlier write's entries pending and is refused.
    #[error("{}", audit_pending_text(.layer_id, *.fenced, *.before_write, .cause))]
    AuditEntriesPending {
        layer_id: String,
        /// Whether the layer's database is fenced, which only a restart clears.
        fenced: bool,
        /// Whether the entries are an earlier write's and this write was refused.
        before_write: bool,
        cause: String,
    },

    /// A bulk write failed after earlier chunks committed. Each chunk is one transaction, so the committed items stay
    /// committed. A failure with nothing committed is not wrapped.
    #[error("stopped with {committed} of {total} items committed, and they stay committed: {source}")]
    ChunkedWriteStopped {
        committed: usize,
        total: usize,
        #[source]
        source: Box<Error>,
    },

    /// The page filter could not decide which layer's version of a page the reader sees.
    #[error("page version lookup failed: {0}")]
    PageVersion(String),

    /// Diversity reranking was requested without a vector query.
    #[error("diversity reranking requires a vector query")]
    DiversityRequiresVector,

    /// A reembedding operation failed.
    #[error("reembed failed: {0}")]
    Reembed(String),

    /// A garbage-collection scan or operation failed.
    #[error("gc failed: {0}")]
    Gc(String),

    /// A semantic entity-resolution operation failed (resolution-embedding
    /// generation or the semantic candidate scan).
    #[error("semantic resolution failed: {0}")]
    Semantic(String),

    /// The fact-resolution verifier (LLM-as-judge) failed to classify a pair.
    #[error("fact verification failed: {0}")]
    FactVerification(String),

    /// The batch fuzzy-resolution sweep would compare more pairs within a
    /// single `entity_type` than the configured budget allows. A loud error
    /// so the trigger to build a candidate-generation index is a measured
    /// signal, not silent quadratic blow-up.
    #[error(
        "fuzzy budget exceeded for entity_type `{entity_type}`: {entities} entities require {comparisons} comparisons (cap {cap})"
    )]
    FuzzyBudgetExceeded {
        entity_type: String,
        entities: u64,
        comparisons: u64,
        cap: u64,
    },

    /// A storage-format migration was requested for a directory that holds no
    /// initialised database (neither a `.db` nor a `.grafeo` registry).
    #[error("no database to migrate at `{path}`")]
    NothingToMigrate { path: String },

    /// The storage-format migration cannot proceed because the target
    /// filesystem lacks roughly twice the slug's size — the headroom
    /// copy-then-swap needs to keep both the `.db` originals and the `.grafeo`
    /// copies on disk at once.
    #[error(
        "insufficient free space to migrate `{path}`: need ~{needed} bytes (2x the {slug_size}-byte slug), have {available}"
    )]
    InsufficientFreeSpace {
        path: String,
        slug_size: u64,
        available: u64,
        needed: u64,
    },

    /// Converting one database to single-file format failed.
    #[error("failed to convert `{path}` to single-file format: {reason}")]
    StorageConversionFailed { path: String, reason: String },

    /// The staged single-file registry failed verification before commit (it
    /// did not open, or referenced a `.grafeo` database that is not on disk).
    /// The migration aborts without renaming, leaving the slug in its original
    /// WAL-directory format.
    #[error("staged registry failed verification, migration aborted: {reason}")]
    StagedRegistryInvalid { reason: String },

    /// A filesystem step of the migration (stat, rename, remove, free-space
    /// probe) failed.
    #[error("storage migration filesystem step failed at `{path}`: {reason}")]
    MigrationIoFailed { path: String, reason: String },

    /// The slug uses the legacy WAL-directory storage format and a single-file
    /// binary refuses to operate on it implicitly. The operator must convert it
    /// first (the actionable command hint is added by the CLI layer).
    #[error(
        "database at `{path}` uses the legacy WAL-directory storage format and must be migrated to single-file format"
    )]
    LegacyStorageFormat { path: String },

    /// Both a single-file (`_registry.grafeo`) and a legacy WAL-directory
    /// (`_registry.db`) registry are present, indicating an interrupted storage
    /// migration. The binary refuses to operate rather than guess which
    /// registry is live.
    #[error(
        "database at `{path}` has both a single-file and a legacy registry present, indicating an interrupted storage migration"
    )]
    InterruptedMigration { path: String },

    /// A filesystem step of a backup-chain operation (read, write, rename,
    /// remove) failed.
    #[error("backup-chain filesystem step failed at `{path}`: {reason}")]
    BackupIoFailed { path: String, reason: String },

    /// A backup-chain manifest exists but could not be parsed.
    #[error("backup chain at `{path}` is corrupt: {reason}")]
    BackupChainCorrupt { path: String, reason: String },

    /// Grafeo's native backup of one database failed.
    #[error("backup of database `{db}` failed: {reason}")]
    BackupFailed { db: String, reason: String },

    /// A backup-chain operation found no chain at the given root (no full
    /// backup has been taken, or the manifest is missing).
    #[error("no backup chain found at `{path}`")]
    NoBackupChain { path: String },

    /// A restore named a round that is not present in the chain manifest.
    #[error("backup round {round} not found in the chain at `{path}`")]
    BackupRoundNotFound { round: u64, path: String },

    /// Grafeo's native restore of one database failed.
    #[error("restore of database `{db}` failed: {reason}")]
    RestoreFailed { db: String, reason: String },

    /// A chain restore refused a non-empty target slug because `force` was not
    /// set.
    #[error("restore target `{path}` is not empty; refusing without an explicit overwrite")]
    RestoreTargetNotEmpty { path: String },

    /// A write into a lower-authority layer was refused because a binding decree
    /// for the same `canonical_id` lives in a strictly higher-authority in-scope
    /// layer. Refused loudly rather than accepted-but-shadowed, so the caller
    /// never believes it recorded a fact that is silently shadowed.
    #[error(
        "write refused: a binding decree for `{canonical_id}` in higher-authority layer `{decree_layer}` cannot be overridden by a write to `{target_layer}`"
    )]
    DecreeBlocksWrite {
        canonical_id: String,
        decree_layer: String,
        target_layer: String,
    },

    /// A commit write was refused because the commit's `repository` and `commit_sha` do not rebuild the ID it is
    /// stored under. A stamp copied from `repository` would then label the commit as another repo's.
    #[error("write refused: {0}")]
    CommitSourceMismatch(elastane_core::CommitSourceMismatch),

    /// An internalization was refused because the source copy is a binding decree
    /// and the target layer is lower authority. No contradicting copy is created.
    #[error(
        "internalization refused: a binding decree for `{canonical_id}` in `{decree_layer}` may not be copied into lower-authority layer `{target_layer}`"
    )]
    DecreeBlocksInternalize {
        canonical_id: String,
        decree_layer: String,
        target_layer: String,
    },

    /// A clear-decree operation named a node that is not a decree. Refused
    /// loudly rather than treated as a silent no-op, so the caller learns the
    /// node carried no `_decree_strength` to clear.
    #[error("not a decree: canonical_id={canonical_id} in layer={layer_id} carries no decree to clear")]
    NotADecree { canonical_id: String, layer_id: String },

    /// A revoke-certification operation named a node that carries no
    /// certification. Refused loudly rather than treated as a silent no-op, so
    /// the caller learns there was no certification to remove.
    #[error("not certified: canonical_id={canonical_id} in layer={layer_id} carries no certification to revoke")]
    NotCertified { canonical_id: String, layer_id: String },

    /// Conflict resolution found a decree for `canonical_id` but the winning
    /// decree layer was absent from that id's grouped candidates. This can only
    /// happen if layers in one fan-out disagree on result column shape, so the
    /// canonical_id derived per-layer for the decree scan does not match the one
    /// derived from the shared columns used for grouping. Refused loudly rather
    /// than returning a non-decreed winner, which would silently drop the
    /// decree's guaranteed authority.
    #[error("decree resolution failed: winning decree layer for `{canonical_id}` is not among its grouped candidates")]
    DecreeWinnerUnresolved { canonical_id: String },
}

impl Error {
    /// The failure itself, with any [`Error::ChunkedWriteStopped`] wrapper removed. A caller that decides on the kind of
    /// failure, such as an HTTP status, looks through the wrapper.
    pub fn without_chunk_context(&self) -> &Error {
        match self {
            Error::ChunkedWriteStopped { source, .. } => source.without_chunk_context(),
            other => other,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_owned_operation_display_names_the_verb_the_id_and_the_remedy() {
        let err = Error::PageOwnedOperation {
            canonical_id: "wiki:page:notes:intro".to_string(),
            operation: "internalize",
            remedy: "publish the whole page with `page_publish`",
        };
        assert_eq!(
            err.to_string(),
            "cannot internalize `wiki:page:notes:intro`: it is a page-owned ID. \
             Instead, publish the whole page with `page_publish`"
        );
    }

    #[test]
    fn lock_held_display_is_operator_readable_without_cli_vocab() {
        let err = Error::LockHeld {
            path: "/tmp/elastane/.lock".to_string(),
            holder: None,
        };
        let display = err.to_string();
        assert!(
            display.contains("another process holds the lock"),
            "lock-held display should be operator-readable; got: {display}"
        );
        assert!(
            display.contains("/tmp/elastane/.lock"),
            "display missing path; got: {display}"
        );
        // The engine error must not leak CLI-specific vocabulary
        // (e.g. the `--instance` hint). That mapping lives in the CLI layer.
        assert!(
            !display.contains("--instance"),
            "engine error must not contain CLI hints; got: {display}"
        );
    }

    #[test]
    fn lock_held_display_names_a_foreign_holder_pid() {
        // Pick a PID that cannot be ours so the "this process" branch is not
        // reached by accident.
        let foreign = std::process::id().wrapping_add(1);
        let display = Error::LockHeld {
            path: "/tmp/elastane/.lock".to_string(),
            holder: Some(foreign),
        }
        .to_string();
        assert!(
            display.contains(&format!("pid {foreign}")),
            "display should name the holding pid; got: {display}"
        );
        assert!(
            !display.contains("this process"),
            "a foreign holder must not be reported as self-contention; got: {display}"
        );
    }

    #[test]
    fn lock_held_display_calls_out_self_contention() {
        // Blocking on a lock our own process already holds means two open
        // handles inside one process, not two processes racing. The message
        // has to say so, because the two have entirely different fixes.
        let display = Error::LockHeld {
            path: "/tmp/elastane/.lock".to_string(),
            holder: Some(std::process::id()),
        }
        .to_string();
        assert!(
            display.contains("this process"),
            "self-contention should be called out explicitly; got: {display}"
        );
    }

    #[test]
    fn lock_held_display_omits_holder_clause_when_unknown() {
        let display = Error::LockHeld {
            path: "/tmp/elastane/.lock".to_string(),
            holder: None,
        }
        .to_string();
        assert!(
            !display.contains("pid"),
            "an unknown holder should add no pid clause; got: {display}"
        );
    }

    #[test]
    fn lock_acquisition_failed_display_describes_setup_failure() {
        let err = Error::LockAcquisitionFailed {
            path: "/tmp/elastane/.lock".to_string(),
            reason: "permission denied".to_string(),
        };
        let display = err.to_string();
        assert!(
            display.contains("failed to acquire lock"),
            "acquisition-failed display should describe the failure; got: {display}"
        );
        assert!(
            display.contains("/tmp/elastane/.lock"),
            "display missing path; got: {display}"
        );
        assert!(
            display.contains("permission denied"),
            "display missing reason; got: {display}"
        );
    }

    #[test]
    fn legacy_storage_format_display_is_operator_readable_without_cli_vocab() {
        let err = Error::LegacyStorageFormat {
            path: "/tmp/elastane/dbs/team".to_string(),
        };
        let display = err.to_string();
        assert!(
            display.contains("legacy WAL-directory storage format"),
            "display should name the legacy format; got: {display}"
        );
        assert!(
            display.contains("/tmp/elastane/dbs/team"),
            "display missing path; got: {display}"
        );
        // The actionable CLI command hint lives in the CLI layer; the engine
        // error must not name a subcommand or CLI flag.
        assert!(
            !display.contains("migrate-storage") && !display.contains("--"),
            "engine error must not contain CLI hints; got: {display}"
        );
    }

    #[test]
    fn interrupted_migration_display_is_operator_readable_without_cli_vocab() {
        let err = Error::InterruptedMigration {
            path: "/tmp/elastane/dbs/team".to_string(),
        };
        let display = err.to_string();
        assert!(
            display.contains("interrupted storage migration"),
            "display should name the interrupted state; got: {display}"
        );
        assert!(
            display.contains("/tmp/elastane/dbs/team"),
            "display missing path; got: {display}"
        );
        assert!(
            !display.contains("migrate-storage") && !display.contains("--"),
            "engine error must not contain CLI hints; got: {display}"
        );
    }

    #[test]
    fn legacy_and_interrupted_have_distinct_displays() {
        let legacy = Error::LegacyStorageFormat { path: "/x".to_string() }.to_string();
        let interrupted = Error::InterruptedMigration { path: "/x".to_string() }.to_string();
        assert_ne!(
            legacy, interrupted,
            "legacy-format and interrupted-migration must produce distinct messages"
        );
    }

    #[test]
    fn lock_held_and_lock_acquisition_failed_have_distinct_displays() {
        let held = Error::LockHeld {
            path: "/x".to_string(),
            holder: None,
        }
        .to_string();
        let failed = Error::LockAcquisitionFailed {
            path: "/x".to_string(),
            reason: "oops".to_string(),
        }
        .to_string();
        assert_ne!(
            held, failed,
            "lock-held and lock-acquisition-failed must produce distinct messages"
        );
    }
}
