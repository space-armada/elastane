//! Which copy of an ID an operation acts on.
//!
//! An ID can live in several visible layers. Update, delete, clear-decree, extract and export
//! all pick one copy by the rules here. The function takes plain facts and holds no session, user
//! or transport, so the whole policy table is unit-tested without a server. The HTTP handler
//! gathers the facts and maps a refusal onto a status.

/// What the operation does with the copy it picks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CopyTarget {
    /// Update: the writable layer's copy, else the only visible holder.
    Update,
    /// Delete and clear-decree: the writable layer's copy, or an explicit layer. Never a fallback.
    Destructive,
    /// Extract and export: the most authoritative copy.
    Read,
}

/// The facts the policy decides from. Layer lists are in priority order, ties broken by layer ID.
#[derive(Debug, Clone, Copy)]
pub(crate) struct CopyFacts<'a> {
    pub canonical_id: &'a str,
    /// Every layer visible to the request.
    pub visible: &'a [String],
    /// The visible layers that hold the ID.
    pub holders: &'a [String],
    /// The caller's writable layer, when it is visible.
    pub writable: Option<&'a str>,
    /// The layer the request named, if any.
    pub explicit: Option<&'a str>,
}

/// Why no copy was chosen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CopyRefusal {
    /// The named layer is not visible to the request.
    UnknownLayer { layer: String },
    /// No copy exists, or none in the named layer.
    NotFound { message: String },
    /// The request needs a layer, and the message names the holders.
    NeedsLayer { message: String },
}

impl CopyRefusal {
    pub(crate) fn message(&self) -> String {
        match self {
            Self::UnknownLayer { layer } => format!("layer `{layer}` is not a visible layer"),
            Self::NotFound { message } | Self::NeedsLayer { message } => message.clone(),
        }
    }
}

/// Names layers as a list of quoted IDs.
pub(crate) fn quoted_layers(ids: &[String]) -> String {
    ids.iter().map(|id| format!("`{id}`")).collect::<Vec<_>>().join(", ")
}

/// Refuses a layer the request cannot see.
///
/// Every read and write that takes a `layer` checks it here, so an unknown layer is refused the same way, by name.
pub(crate) fn require_visible_layer(visible: &[String], layer: &str) -> Result<(), CopyRefusal> {
    if visible.iter().any(|v| v == layer) {
        Ok(())
    } else {
        Err(CopyRefusal::UnknownLayer {
            layer: layer.to_owned(),
        })
    }
}

/// Picks the layer whose copy the operation acts on.
///
/// A named layer wins and must be visible and hold the ID. Without one, `target` decides.
pub(crate) fn choose_copy(facts: CopyFacts<'_>, target: CopyTarget) -> Result<String, CopyRefusal> {
    let CopyFacts {
        canonical_id,
        visible,
        holders,
        writable,
        explicit,
    } = facts;

    let not_found = |detail: &str| {
        let held = if holders.is_empty() {
            String::new()
        } else {
            format!(". It is held by: {}", quoted_layers(holders))
        };
        CopyRefusal::NotFound {
            message: format!("memory not found: {canonical_id}{detail}{held}"),
        }
    };

    if let Some(layer) = explicit {
        require_visible_layer(visible, layer)?;
        if !holders.iter().any(|h| h == layer) {
            return Err(not_found(&format!(" in layer `{layer}`")));
        }
        return Ok(layer.to_owned());
    }

    let writable_holds = writable.filter(|w| holders.iter().any(|h| h == w));
    match target {
        CopyTarget::Read => holders.first().cloned().ok_or_else(|| not_found("")),
        CopyTarget::Update => match (writable_holds, holders) {
            (Some(w), _) => Ok(w.to_owned()),
            (None, []) => Err(not_found("")),
            (None, [only]) => Ok(only.clone()),
            (None, _) => Err(CopyRefusal::NeedsLayer {
                message: format!(
                    "memory {canonical_id} is held by several layers and none is your writable layer: {}. \
                     Pass `layer` to choose one",
                    quoted_layers(holders)
                ),
            }),
        },
        CopyTarget::Destructive => match writable_holds {
            Some(w) => Ok(w.to_owned()),
            None if holders.is_empty() => Err(not_found("")),
            None => Err(CopyRefusal::NeedsLayer {
                message: format!(
                    "memory {canonical_id} is not in your writable layer. It is held by: {}. \
                     Pass `layer` to target one",
                    quoted_layers(holders)
                ),
            }),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(names: &[&str]) -> Vec<String> {
        names.iter().map(|n| (*n).to_owned()).collect()
    }

    fn pick(
        holders: &[&str],
        writable: Option<&str>,
        explicit: Option<&str>,
        target: CopyTarget,
    ) -> Result<String, CopyRefusal> {
        let visible = ids(&["shared", "shared2", "alice"]);
        let holders = ids(holders);
        choose_copy(
            CopyFacts {
                canonical_id: "notes:a",
                visible: &visible,
                holders: &holders,
                writable,
                explicit,
            },
            target,
        )
    }

    #[test]
    fn a_named_layer_wins_for_every_target() {
        for target in [CopyTarget::Update, CopyTarget::Destructive, CopyTarget::Read] {
            let chosen = pick(&["shared", "alice"], Some("alice"), Some("shared"), target);
            assert_eq!(chosen.as_deref(), Ok("shared"), "{target:?}");
        }
    }

    #[test]
    fn a_named_layer_must_be_visible_and_must_hold_the_id() {
        for target in [CopyTarget::Update, CopyTarget::Destructive, CopyTarget::Read] {
            let err = pick(&["alice"], Some("alice"), Some("nowhere"), target).unwrap_err();
            assert_eq!(
                err,
                CopyRefusal::UnknownLayer {
                    layer: "nowhere".to_owned()
                }
            );
            assert!(err.message().contains("nowhere"));

            let err = pick(&["alice"], Some("alice"), Some("shared"), target).unwrap_err();
            assert!(matches!(err, CopyRefusal::NotFound { .. }), "{target:?}");
            assert!(err.message().contains("`shared`") && err.message().contains("`alice`"));
        }
    }

    #[test]
    fn update_prefers_the_writable_copy_then_the_only_holder() {
        assert_eq!(
            pick(&["shared", "alice"], Some("alice"), None, CopyTarget::Update).as_deref(),
            Ok("alice")
        );
        assert_eq!(
            pick(&["shared"], Some("alice"), None, CopyTarget::Update).as_deref(),
            Ok("shared")
        );
        // A caller with no writable layer holds no copy, which is not an error.
        assert_eq!(
            pick(&["shared"], None, None, CopyTarget::Update).as_deref(),
            Ok("shared")
        );
    }

    #[test]
    fn update_refuses_several_holders_when_none_is_writable_naming_them_all() {
        let err = pick(&["shared", "shared2"], Some("alice"), None, CopyTarget::Update).unwrap_err();
        assert!(matches!(err, CopyRefusal::NeedsLayer { .. }));
        assert!(err.message().contains("`shared`") && err.message().contains("`shared2`"));
        assert!(err.message().contains("`layer`"));
    }

    #[test]
    fn destructive_never_falls_back_to_another_holder() {
        assert_eq!(
            pick(&["shared", "alice"], Some("alice"), None, CopyTarget::Destructive).as_deref(),
            Ok("alice")
        );
        // The retry after the caller's own copy is gone leaves one holder, and still refuses.
        let err = pick(&["shared"], Some("alice"), None, CopyTarget::Destructive).unwrap_err();
        assert!(matches!(err, CopyRefusal::NeedsLayer { .. }));
        assert!(err.message().contains("`shared`"));
        let err = pick(&["shared"], None, None, CopyTarget::Destructive).unwrap_err();
        assert!(matches!(err, CopyRefusal::NeedsLayer { .. }));
    }

    #[test]
    fn read_takes_the_first_holder_in_priority_order() {
        assert_eq!(
            pick(&["shared", "shared2", "alice"], Some("alice"), None, CopyTarget::Read).as_deref(),
            Ok("shared")
        );
        assert_eq!(pick(&["alice"], None, None, CopyTarget::Read).as_deref(), Ok("alice"));
    }

    #[test]
    fn no_holder_is_not_found_for_every_target() {
        for target in [CopyTarget::Update, CopyTarget::Destructive, CopyTarget::Read] {
            let err = pick(&[], Some("alice"), None, target).unwrap_err();
            assert!(matches!(err, CopyRefusal::NotFound { .. }), "{target:?}");
            assert!(err.message().contains("memory not found: notes:a"));
        }
    }

    #[test]
    fn a_writable_layer_that_is_not_a_holder_is_ignored() {
        assert_eq!(
            pick(&["shared"], Some("alice"), None, CopyTarget::Read).as_deref(),
            Ok("shared")
        );
    }
}
