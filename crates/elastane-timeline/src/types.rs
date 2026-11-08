use std::fmt;
use std::str::FromStr;
use std::time::SystemTime;

use elastane_core::LayerId;
use serde::{Deserialize, Serialize};

use crate::Error;

/// The kind of mutation recorded in a changelog entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChangeAction {
    /// A new entity was created.
    Create,
    /// An existing entity was updated.
    Update,
    /// An entity was deleted (or soft-deleted).
    Delete,
    /// An entity was promoted from one layer to another.
    Promote { from: LayerId, to: LayerId },
    /// An entity was demoted from one layer to another.
    Demote { from: LayerId, to: LayerId },
    /// An entity was promoted by automated consensus.
    ConsensusPromote { from: LayerId, to: LayerId },
    /// An entity was materialized from consensus across multiple source layers.
    Materialize { sources: Vec<LayerId>, target: LayerId },
    /// An entity was internalized (derived copy) from one layer to another.
    Internalize { from: LayerId, to: LayerId },
    /// A decree was cleared, demoting the entity to an ordinary fact in its
    /// layer. The affected layer is the entry's `layer` field; no source or
    /// target is carried.
    ClearDecree,
    /// A fact was certified: a reviewed-and-validated attestation was stamped or
    /// replaced. The affected layer is the entry's `layer` field.
    CertifyFact,
    /// A fact's certification was removed. The affected layer is the entry's
    /// `layer` field.
    RevokeCertification,
}

impl fmt::Display for ChangeAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Create => write!(f, "Create"),
            Self::Update => write!(f, "Update"),
            Self::Delete => write!(f, "Delete"),
            Self::Promote { .. } => write!(f, "Promote"),
            Self::Demote { .. } => write!(f, "Demote"),
            Self::ConsensusPromote { .. } => write!(f, "ConsensusPromote"),
            Self::Materialize { .. } => write!(f, "Materialize"),
            Self::Internalize { .. } => write!(f, "Internalize"),
            Self::ClearDecree => write!(f, "ClearDecree"),
            Self::CertifyFact => write!(f, "CertifyFact"),
            Self::RevokeCertification => write!(f, "RevokeCertification"),
        }
    }
}

/// Whether the mutated entity is a node or an edge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EntityKind {
    Node,
    Edge,
}

impl fmt::Display for EntityKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Node => write!(f, "Node"),
            Self::Edge => write!(f, "Edge"),
        }
    }
}

impl FromStr for EntityKind {
    type Err = Error;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s {
            "Node" => Ok(Self::Node),
            "Edge" => Ok(Self::Edge),
            _ => Err(Error::InvalidEntityKind(s.to_string())),
        }
    }
}

/// Why an otherwise non-default authority-layer write was allowed.
///
/// Recorded on a changelog entry when an explicit write grant authorized the
/// mutation. It snapshots the matched grant so a historical record stays
/// intelligible after the grant is revoked: the stable `grant_id` plus the match
/// tuple (`grantee_kind` / `grantee_key` / `grantee_value`) and the principal
/// type of the acting identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WriteProvenance {
    /// The principal type of the acting identity (e.g. `interactive`, `service`).
    pub principal_type: String,
    /// The stable ID of the grant that authorized the write.
    pub grant_id: String,
    /// The matched grant's grantee kind (`identity` or `attribute`).
    pub grantee_kind: String,
    /// The matched grant's grantee key (`identity` or an attribute key).
    pub grantee_key: String,
    /// The matched grant's grantee value.
    pub grantee_value: String,
}

/// How an operator's identity was established.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperatorSource {
    /// A verified token identity.
    Authenticated,
    /// A local OS user that `$ELASTANE_USER` or `$USER` asserts.
    LocalOs,
}

/// The operator who ran a maintenance pass, beside the fixed actor the pass records under.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntryOperator {
    pub identity: String,
    pub source: OperatorSource,
}

/// A single entry in the timeline changelog.
///
/// Records a mutation with application-level context: who performed it, which
/// layer it affected, what kind of action it was, and before/after snapshots.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChangelogEntry {
    /// The operator who ran the pass that wrote this entry. Absent on every entry that is not a maintenance pass.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operator: Option<EntryOperator>,
    /// Whether the change feed must never serve this entry. Audit-only entries live under their own labels.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub audit_only: bool,
    /// Stable key of a transactional outbox entry; absent on older and ordinary events.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outbox_key: Option<String>,
    /// Monotonically increasing sequence number.
    pub id: u64,
    /// Wall-clock time when the entry was recorded.
    pub timestamp: SystemTime,
    /// The actor (user or system) that performed the mutation.
    pub actor: String,
    /// The layer where the mutation occurred.
    pub layer: LayerId,
    /// The kind of mutation.
    pub action: ChangeAction,
    /// Whether the mutated entity is a node or an edge.
    pub entity_kind: EntityKind,
    /// The canonical ID (for nodes) or serialized ID (for edges) of the entity.
    pub entity_id: String,
    /// Property snapshot before the mutation, if applicable.
    pub before: Option<serde_json::Value>,
    /// Property snapshot after the mutation, if applicable.
    pub after: Option<serde_json::Value>,
    /// Grant provenance, present when an explicit write grant authorized the
    /// mutation. `None` for ordinary own-layer or system-autonomous writes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<WriteProvenance>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn test_layer_id(name: &str) -> LayerId {
        LayerId::new(name).unwrap()
    }

    #[test]
    fn change_action_display() {
        assert_eq!(ChangeAction::Create.to_string(), "Create");
        assert_eq!(ChangeAction::Update.to_string(), "Update");
        assert_eq!(ChangeAction::Delete.to_string(), "Delete");
        assert_eq!(ChangeAction::ClearDecree.to_string(), "ClearDecree");
        assert_eq!(ChangeAction::CertifyFact.to_string(), "CertifyFact");
        assert_eq!(ChangeAction::RevokeCertification.to_string(), "RevokeCertification");
        assert_eq!(
            ChangeAction::Promote {
                from: test_layer_id("a"),
                to: test_layer_id("b"),
            }
            .to_string(),
            "Promote"
        );
        assert_eq!(
            ChangeAction::Demote {
                from: test_layer_id("b"),
                to: test_layer_id("a"),
            }
            .to_string(),
            "Demote"
        );
        assert_eq!(
            ChangeAction::ConsensusPromote {
                from: test_layer_id("alice"),
                to: test_layer_id("shared"),
            }
            .to_string(),
            "ConsensusPromote"
        );
        assert_eq!(
            ChangeAction::Materialize {
                sources: vec![test_layer_id("alice"), test_layer_id("bob")],
                target: test_layer_id("team-foo"),
            }
            .to_string(),
            "Materialize"
        );
    }

    #[test]
    fn entity_kind_display() {
        assert_eq!(EntityKind::Node.to_string(), "Node");
        assert_eq!(EntityKind::Edge.to_string(), "Edge");
    }

    #[test]
    fn changelog_entry_fields() {
        let entry = ChangelogEntry {
            operator: None,
            audit_only: false,
            outbox_key: None,
            id: 1,
            timestamp: SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000),
            actor: "alice".to_string(),
            layer: test_layer_id("shared"),
            action: ChangeAction::Create,
            entity_kind: EntityKind::Node,
            entity_id: "node-1".to_string(),
            before: None,
            after: Some(serde_json::json!({"name": "Alice"})),
            provenance: None,
        };

        assert_eq!(entry.id, 1);
        assert_eq!(entry.actor, "alice");
        assert_eq!(entry.layer.as_str(), "shared");
        assert_eq!(entry.action, ChangeAction::Create);
        assert_eq!(entry.entity_kind, EntityKind::Node);
        assert_eq!(entry.entity_id, "node-1");
        assert!(entry.before.is_none());
        assert!(entry.after.is_some());
    }

    #[test]
    fn the_outbox_key_is_optional_on_the_wire_in_both_directions() {
        let entry = ChangelogEntry {
            operator: None,
            audit_only: false,
            outbox_key: Some("[\"alice\",100,0]".to_string()),
            id: 1,
            timestamp: SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000),
            actor: "alice".to_string(),
            layer: test_layer_id("shared"),
            action: ChangeAction::Create,
            entity_kind: EntityKind::Node,
            entity_id: "node-1".to_string(),
            before: None,
            after: None,
            provenance: None,
        };
        let wire = serde_json::to_value(&entry).unwrap();
        assert_eq!(wire["outbox_key"], "[\"alice\",100,0]");

        // An entry from a build that predates the key deserializes with none.
        let mut older = wire.clone();
        older.as_object_mut().unwrap().remove("outbox_key");
        let parsed: ChangelogEntry = serde_json::from_value(older).unwrap();
        assert_eq!(parsed.outbox_key, None);
        assert!(serde_json::to_value(&parsed).unwrap().get("outbox_key").is_none());

        // A reader whose entry has no such field ignores the key.
        #[derive(Deserialize)]
        struct OlderEntry {
            id: u64,
            actor: String,
        }
        let reader: OlderEntry = serde_json::from_value(wire).unwrap();
        assert_eq!((reader.id, reader.actor.as_str()), (1, "alice"));
    }

    #[test]
    fn promote_action_carries_layer_ids() {
        let action = ChangeAction::Promote {
            from: test_layer_id("draft"),
            to: test_layer_id("shared"),
        };
        if let ChangeAction::Promote { from, to } = &action {
            assert_eq!(from.as_str(), "draft");
            assert_eq!(to.as_str(), "shared");
        } else {
            panic!("expected Promote variant");
        }
    }

    #[test]
    fn consensus_promote_action_carries_layer_ids() {
        let action = ChangeAction::ConsensusPromote {
            from: test_layer_id("alice"),
            to: test_layer_id("shared"),
        };
        if let ChangeAction::ConsensusPromote { from, to } = &action {
            assert_eq!(from.as_str(), "alice");
            assert_eq!(to.as_str(), "shared");
        } else {
            panic!("expected ConsensusPromote variant");
        }
    }

    #[test]
    fn demote_action_carries_layer_ids() {
        let action = ChangeAction::Demote {
            from: test_layer_id("shared"),
            to: test_layer_id("draft"),
        };
        if let ChangeAction::Demote { from, to } = &action {
            assert_eq!(from.as_str(), "shared");
            assert_eq!(to.as_str(), "draft");
        } else {
            panic!("expected Demote variant");
        }
    }
}
