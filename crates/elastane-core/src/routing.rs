//! Branch-aware ingestion routing: rule types, shared-tier layer IDs, and the selector overlap test.
//!
//! Everything here is pure. The registry stores rules and enforces the layer invariants. The admin commands and the
//! server share these functions so they cannot drift apart.

use std::collections::BTreeMap;
use std::fmt;

use crate::{Error, LayerId, Result, TierName};

/// Prefix that marks a shared-tier layer ID. No identity may take it.
pub const SHARED_LAYER_ID_PREFIX: &str = "@shared/";

/// Selector keys that never count when a routed run picks a layer, so a layer
/// that requires them can never be a routing target.
pub const ROUTING_EXCLUDED_SELECTOR_KEYS: [&str; 2] = ["user", "language"];

/// What a routing rule matches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RoutePattern {
    /// A literal branch name.
    Branch(String),
    /// The repo's default branch, as its `.elastane.toml` names it.
    DefaultBranch,
    /// Every named branch. Never a detached or non-git run.
    CatchAll,
}

impl RoutePattern {
    /// Builds a literal-branch pattern, refusing names git would refuse.
    pub fn branch(name: &str) -> Result<Self> {
        validate_branch_name(name).map_err(|reason| Error::InvalidRoutingRule { reason })?;
        Ok(Self::Branch(name.to_string()))
    }

    /// The stored kind: `branch`, `default-branch`, or `catch-all`.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Branch(_) => "branch",
            Self::DefaultBranch => "default-branch",
            Self::CatchAll => "catch-all",
        }
    }

    /// The literal branch name, for a literal pattern only.
    pub fn branch_name(&self) -> Option<&str> {
        match self {
            Self::Branch(name) => Some(name),
            _ => None,
        }
    }

    /// Rebuilds a pattern from its stored kind and branch name.
    pub fn from_parts(kind: &str, branch: Option<&str>) -> Result<Self> {
        match (kind, branch) {
            ("branch", Some(name)) => Self::branch(name),
            ("branch", None) => Err(Error::InvalidRoutingRule {
                reason: "a `branch` rule needs a branch name".to_string(),
            }),
            ("default-branch", None) => Ok(Self::DefaultBranch),
            ("catch-all", None) => Ok(Self::CatchAll),
            ("default-branch" | "catch-all", Some(_)) => Err(Error::InvalidRoutingRule {
                reason: format!("a `{kind}` rule takes no branch name"),
            }),
            (other, _) => Err(Error::InvalidRoutingRule {
                reason: format!("unknown rule kind `{other}` (expected: branch, default-branch, catch-all)"),
            }),
        }
    }
}

impl fmt::Display for RoutePattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Branch(name) => write!(f, "branch {name}"),
            Self::DefaultBranch => f.write_str("default-branch"),
            Self::CatchAll => f.write_str("catch-all"),
        }
    }
}

/// One ordered routing rule. Positions are 1-based and contiguous. The first
/// matching rule wins.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoutingRule {
    pub position: usize,
    pub pattern: RoutePattern,
    pub target_tier: TierName,
}

impl fmt::Display for RoutingRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "rule {} ({} -> {})", self.position, self.pattern, self.target_tier)
    }
}

/// Checks a branch name the way `git check-ref-format --branch` does.
///
/// Globs are refused for free: `*` is not a valid ref character. `HEAD` is
/// refused because a detached checkout reports it.
pub fn validate_branch_name(name: &str) -> std::result::Result<(), String> {
    let bad = |why: &str| Err(format!("invalid branch name `{name}`: {why}"));
    if name.is_empty() {
        return bad("it is empty");
    }
    if name == "@" || name == "HEAD" {
        return bad("it is reserved");
    }
    if name.starts_with('-') {
        return bad("it starts with `-`");
    }
    if name.starts_with('/') || name.ends_with('/') || name.contains("//") {
        return bad("it has an empty path component");
    }
    if name.ends_with('.') {
        return bad("it ends with `.`");
    }
    if name.contains("..") {
        return bad("it contains `..`");
    }
    if name.contains("@{") {
        return bad("it contains `@{`");
    }
    if let Some(c) = name
        .chars()
        .find(|c| c.is_control() || matches!(c, ' ' | '~' | '^' | ':' | '?' | '*' | '[' | '\\'))
    {
        return bad(&format!(
            "it contains `{}`, and patterns are literal names, not globs",
            c.escape_default()
        ));
    }
    for component in name.split('/') {
        if component.starts_with('.') {
            return bad("a path component starts with `.`");
        }
        if component.ends_with(".lock") {
            return bad("a path component ends with `.lock`");
        }
    }
    Ok(())
}

/// Warnings the set-rule command prints before a rule applies.
///
/// `rules` is the list after the insert. `tier_has_layers` says whether the
/// added rule's target tier holds any layer yet.
pub fn rule_set_warnings(
    rules: &[RoutingRule],
    added: &RoutingRule,
    identity_tier: &TierName,
    tier_has_layers: bool,
) -> Vec<String> {
    let mut warnings = Vec::new();

    for earlier in rules.iter().filter(|r| r.position < added.position) {
        if earlier.pattern == RoutePattern::CatchAll || earlier.pattern == added.pattern {
            warnings.push(format!(
                "{added} is unreachable: {earlier} matches first. Move it before that rule or remove it."
            ));
            break;
        }
    }

    if added.pattern == RoutePattern::DefaultBranch {
        warnings.push(
            "this rule uses the default-branch token. Every repo that ingests into this database needs a \
             `default_branch` field in its `.elastane.toml`. A repo without it fails on every branch, so the \
             fix is a commit in each affected repo."
                .to_string(),
        );
    }

    if added.target_tier != *identity_tier {
        warnings.push(format!(
            "tier `{}` is not the identity tier. Pre-routing CLIs and connectors that ingest into this database \
             are refused from now on, with an error that names the CLI upgrade.",
            added.target_tier
        ));
        warnings.push(
            "detached HEAD runs are refused too, since their branch is unknown. Pass `--branch <name>` to declare \
             the branch, or `--target-tier <tier>` to skip the rules."
                .to_string(),
        );
        warnings.push(format!(
            "runs routed to `{}` need a write grant there. Interactive principals are refused under the default \
             policy. Use a service token or an explicit grant (`elastane policy grant`).",
            added.target_tier
        ));
        if !tier_has_layers {
            warnings.push(format!(
                "tier `{}` has no layers. Routed runs fail until one exists. Create it with \
                 `elastane shared-layer create`.",
                added.target_tier
            ));
        }
    }

    warnings
}

/// The first rule whose target tier is not in `tiers`, if any.
pub fn first_rule_targeting_missing_tier<'a>(rules: &'a [RoutingRule], tiers: &[TierName]) -> Option<&'a RoutingRule> {
    rules.iter().find(|rule| !tiers.contains(&rule.target_tier))
}

/// Derives a shared-tier layer's ID from its tier and selector set.
///
/// The form is `@shared/{tier}/{key}={value},{key}={value}`. Keys are sorted.
/// Every byte outside `[A-Za-z0-9._-]` in the tier, keys, and values is
/// percent-encoded as UTF-8 with uppercase hex. So each (tier, selectors) pair
/// has exactly one ID. An empty selector set gives `@shared/{tier}/`.
///
/// The ID is a name. Nothing parses it.
pub fn shared_layer_id(tier: &TierName, selectors: &BTreeMap<String, String>) -> LayerId {
    let pairs: Vec<String> = selectors
        .iter()
        .map(|(key, value)| format!("{}={}", percent_encode(key), percent_encode(value)))
        .collect();
    let id = format!(
        "{SHARED_LAYER_ID_PREFIX}{}/{}",
        percent_encode(tier.as_str()),
        pairs.join(",")
    );
    LayerId::new(id).expect("a shared layer ID is never empty")
}

/// Percent-encodes every byte outside `[A-Za-z0-9._-]`.
fn percent_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// Whether an ID is in the reserved shared-tier namespace.
pub fn is_shared_layer_id(id: &str) -> bool {
    id.starts_with(SHARED_LAYER_ID_PREFIX)
}

/// Whether two layers in one tier can both match a single repo.
///
/// Layer selectors are single-valued. Two layers overlap when no key they both
/// define has different values. A `{}` layer overlaps every layer.
pub fn selectors_overlap(a: &BTreeMap<String, String>, b: &BTreeMap<String, String>) -> bool {
    a.iter()
        .all(|(key, value)| b.get(key).is_none_or(|other| other == value))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tier(name: &str) -> TierName {
        TierName::new(name).unwrap()
    }

    fn sel(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    fn rule(position: usize, pattern: RoutePattern, target: &str) -> RoutingRule {
        RoutingRule {
            position,
            pattern,
            target_tier: tier(target),
        }
    }

    #[test]
    fn shared_id_has_the_documented_form() {
        let id = shared_layer_id(&tier("project"), &sel(&[("project", "web")]));
        assert_eq!(id.as_str(), "@shared/project/project=web");
    }

    #[test]
    fn shared_id_sorts_keys() {
        let id = shared_layer_id(&tier("project"), &sel(&[("team", "core"), ("project", "web")]));
        assert_eq!(id.as_str(), "@shared/project/project=web,team=core");
    }

    #[test]
    fn shared_id_of_an_empty_selector_set_ends_at_the_slash() {
        let id = shared_layer_id(&tier("project"), &BTreeMap::new());
        assert_eq!(id.as_str(), "@shared/project/");
    }

    #[test]
    fn shared_id_keeps_unreserved_bytes() {
        let id = shared_layer_id(&tier("project"), &sel(&[("k.1_x-y", "Az09._-")]));
        assert_eq!(id.as_str(), "@shared/project/k.1_x-y=Az09._-");
    }

    #[test]
    fn shared_id_encodes_every_other_byte_as_uppercase_hex() {
        let id = shared_layer_id(&tier("project"), &sel(&[("a b", "x/y,z=w")]));
        assert_eq!(id.as_str(), "@shared/project/a%20b=x%2Fy%2Cz%3Dw");
    }

    #[test]
    fn shared_id_encodes_percent_first_so_it_never_double_encodes() {
        let id = shared_layer_id(&tier("project"), &sel(&[("k", "50%/x")]));
        assert_eq!(id.as_str(), "@shared/project/k=50%25%2Fx");
    }

    #[test]
    fn shared_id_encodes_multibyte_characters_as_utf8_bytes() {
        let id = shared_layer_id(&tier("project"), &sel(&[("k", "é")]));
        assert_eq!(id.as_str(), "@shared/project/k=%C3%A9");
    }

    #[test]
    fn shared_id_separates_selector_sets_that_would_collide_unencoded() {
        let one = shared_layer_id(&tier("project"), &sel(&[("a", "b,c=d")]));
        let two = shared_layer_id(&tier("project"), &sel(&[("a", "b"), ("c", "d")]));
        assert_ne!(one, two);
    }

    #[test]
    fn overlap_when_no_shared_key_differs() {
        assert!(selectors_overlap(&sel(&[]), &sel(&[("project", "api")])));
        assert!(selectors_overlap(&sel(&[("project", "api")]), &sel(&[])));
        assert!(selectors_overlap(&sel(&[]), &sel(&[])));
        assert!(selectors_overlap(
            &sel(&[("project", "api")]),
            &sel(&[("project", "api"), ("team", "x")])
        ));
        assert!(selectors_overlap(&sel(&[("project", "api")]), &sel(&[("team", "x")])));
    }

    #[test]
    fn no_overlap_when_a_shared_key_differs() {
        assert!(!selectors_overlap(
            &sel(&[("project", "api")]),
            &sel(&[("project", "web")])
        ));
        assert!(!selectors_overlap(
            &sel(&[("project", "api"), ("team", "x")]),
            &sel(&[("project", "api"), ("team", "y")])
        ));
    }

    #[test]
    fn branch_names_follow_check_ref_format() {
        for ok in ["main", "feature/x", "release-1.2", "a.b", "user/ripta/wip", "x@y"] {
            assert!(validate_branch_name(ok).is_ok(), "{ok} should be valid");
        }
        for bad in [
            "",
            "@",
            "HEAD",
            "-x",
            "/x",
            "x/",
            "a//b",
            "a..b",
            "x.",
            "a b",
            "a~b",
            "a^b",
            "a:b",
            "a?b",
            "a*b",
            "a[b",
            "a\\b",
            "a@{b",
            "x/.hidden",
            "x.lock",
            "x.lock/y",
            "tab\there",
        ] {
            assert!(validate_branch_name(bad).is_err(), "{bad:?} should be invalid");
        }
    }

    #[test]
    fn globs_are_refused_with_a_reason() {
        let err = validate_branch_name("release/*").unwrap_err();
        assert!(err.contains("not globs"), "{err}");
    }

    #[test]
    fn pattern_round_trips_through_its_parts() {
        for pattern in [
            RoutePattern::Branch("main".to_string()),
            RoutePattern::DefaultBranch,
            RoutePattern::CatchAll,
        ] {
            let rebuilt = RoutePattern::from_parts(pattern.kind(), pattern.branch_name()).unwrap();
            assert_eq!(rebuilt, pattern);
        }
    }

    #[test]
    fn pattern_parts_reject_inconsistent_input() {
        assert!(RoutePattern::from_parts("branch", None).is_err());
        assert!(RoutePattern::from_parts("catch-all", Some("main")).is_err());
        assert!(RoutePattern::from_parts("default-branch", Some("main")).is_err());
        assert!(RoutePattern::from_parts("glob", Some("a*")).is_err());
        assert!(RoutePattern::from_parts("branch", Some("a*")).is_err());
    }

    #[test]
    fn identity_only_rule_warns_about_nothing() {
        let added = rule(1, RoutePattern::CatchAll, "user");
        let warnings = rule_set_warnings(std::slice::from_ref(&added), &added, &tier("user"), true);
        assert!(warnings.is_empty(), "{warnings:?}");
    }

    #[test]
    fn non_identity_rule_warns_about_old_clients_detached_runs_and_grants() {
        let added = rule(1, RoutePattern::Branch("main".to_string()), "project");
        let warnings = rule_set_warnings(std::slice::from_ref(&added), &added, &tier("user"), true);
        let joined = warnings.join("\n");
        assert!(joined.contains("Pre-routing CLIs and connectors"), "{joined}");
        assert!(joined.contains("detached HEAD"), "{joined}");
        assert!(joined.contains("--branch"), "{joined}");
        assert!(joined.contains("write grant"), "{joined}");
        assert!(!joined.contains("default_branch"), "{joined}");
        assert!(!joined.contains("has no layers"), "{joined}");
    }

    #[test]
    fn token_rule_warns_about_default_branch_even_for_the_identity_tier() {
        let added = rule(1, RoutePattern::DefaultBranch, "user");
        let warnings = rule_set_warnings(std::slice::from_ref(&added), &added, &tier("user"), true);
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("default_branch"));
    }

    #[test]
    fn rule_into_an_empty_tier_warns_about_missing_layers() {
        let added = rule(1, RoutePattern::CatchAll, "project");
        let warnings = rule_set_warnings(std::slice::from_ref(&added), &added, &tier("user"), false);
        assert!(warnings.iter().any(|w| w.contains("has no layers")));
    }

    #[test]
    fn rule_behind_a_catch_all_or_a_twin_warns_it_is_unreachable() {
        let first = rule(1, RoutePattern::CatchAll, "user");
        let second = rule(2, RoutePattern::Branch("main".to_string()), "user");
        let warnings = rule_set_warnings(&[first.clone(), second.clone()], &second, &tier("user"), true);
        assert!(warnings.iter().any(|w| w.contains("unreachable")), "{warnings:?}");

        let twin_a = rule(1, RoutePattern::Branch("main".to_string()), "user");
        let twin_b = rule(2, RoutePattern::Branch("main".to_string()), "project");
        let warnings = rule_set_warnings(&[twin_a, twin_b.clone()], &twin_b, &tier("user"), true);
        assert!(warnings.iter().any(|w| w.contains("unreachable")), "{warnings:?}");
    }

    #[test]
    fn finds_the_first_rule_that_targets_a_missing_tier() {
        let rules = vec![
            rule(1, RoutePattern::CatchAll, "user"),
            rule(2, RoutePattern::Branch("main".to_string()), "project"),
        ];
        let kept = vec![tier("org"), tier("user")];
        let found = first_rule_targeting_missing_tier(&rules, &kept).unwrap();
        assert_eq!(found.position, 2);
        assert!(first_rule_targeting_missing_tier(&rules, &[tier("project"), tier("user")]).is_none());
    }
}
