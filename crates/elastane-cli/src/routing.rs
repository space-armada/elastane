//! Which layer an ingestion run writes to, and whether the principal may write it.
//!
//! The server's route endpoint, the batch re-check, and local ingestion all resolve through [`resolve_route`]. It
//! takes plain facts and holds no session, header, or transport. The HTTP handler gathers the facts and maps a
//! [`RouteRefusal`] onto a status. Routing chooses a target. Authorization decides whether the write is allowed.

use std::collections::{BTreeMap, BTreeSet};

use elastane_core::{
    AuthenticatedUser, GrantCapability, GranteeKind, LayerGrant, LayerId, LayerRegistration, LayerRegistry,
    ROUTING_EXCLUDED_SELECTOR_KEYS, RoutePattern, RoutingRule, TierHierarchy, TierName, WriteScope,
    resolve_effective_policy, validate_branch_name,
};
use elastane_protocol::{RouteAuthorizationDto, RouteResolveResponse, RouteSourceDto, RoutingRuleDto};

// ---------------------------------------------------------------------------
// Write authorization
// ---------------------------------------------------------------------------

/// What the write policy of a database says. The registry answers it in production. Tests supply their own.
pub(crate) trait WritePolicy {
    /// The effective `write_scope` of a tier.
    fn write_scope(&self, tier: &TierName) -> elastane_core::Result<WriteScope>;
    /// The grants on a layer.
    fn write_grants(&self, layer: &LayerId) -> elastane_core::Result<Vec<LayerGrant>>;
}

/// A [`WritePolicy`] read from the registry, with the shipped defaults for tiers that have no stored policy.
pub(crate) struct RegistryPolicy<'a> {
    pub registry: &'a LayerRegistry,
    pub identity_tier: &'a TierName,
}

impl WritePolicy for RegistryPolicy<'_> {
    fn write_scope(&self, tier: &TierName) -> elastane_core::Result<WriteScope> {
        let explicit = self.registry.load_tier_policy(tier)?;
        // `true`: callers only ask once auth is required.
        Ok(resolve_effective_policy(tier, explicit.as_ref(), self.identity_tier, true).write_scope)
    }

    fn write_grants(&self, layer: &LayerId) -> elastane_core::Result<Vec<LayerGrant>> {
        self.registry.load_layer_grants(layer)
    }
}

/// Outcome of the tier-level write_scope check for a target layer.
#[derive(Debug)]
pub(crate) enum WriteScopeDecision {
    /// The scope fully authorizes the write, so no writable-layer match is needed.
    ///
    /// That is `service-only` for a service or engine principal, with no grant. It is also `explicit` with the
    /// matching grant, which is carried for audit provenance.
    Authorized(Option<LayerGrant>),
    /// The scope is `own`, or the layer is unknown to the registry.
    ///
    /// The caller must still confirm the target is the principal's own writable layer.
    RequireOwnLayer,
}

/// Why a write-scope check failed.
#[derive(Debug)]
pub(crate) enum WriteError {
    /// The principal may not write the layer.
    Forbidden(String),
    /// The registry could not answer.
    Core(elastane_core::Error),
}

impl From<elastane_core::Error> for WriteError {
    fn from(error: elastane_core::Error) -> Self {
        Self::Core(error)
    }
}

/// Returns true when a layer write grant admits the authenticated user.
///
/// An identity grant matches the user's identity string. An attribute grant matches when the user carries the grant's
/// value under the grant's attribute key. Only attribute-providing auth protocols populate `attributes`, so a static
/// API key satisfies identity grants only.
pub(crate) fn grant_matches(grant: &LayerGrant, user: &AuthenticatedUser) -> bool {
    match grant.grantee_kind {
        GranteeKind::Identity => grant.grantee_value == user.identity,
        GranteeKind::Attribute => user
            .attributes
            .get(&grant.grantee_key)
            .is_some_and(|values| values.iter().any(|v| v == &grant.grantee_value)),
    }
}

/// Decides the tier-level write_scope policy for a layer.
///
/// - `Own`: defers to the writable-layer check (`RequireOwnLayer`).
/// - `ServiceOnly`: rejects interactive (non-service) users. A service or engine principal is `Authorized` without a
///   writable-layer match.
/// - `Explicit`: admits only a principal matching a write grant on the layer, by identity or attribute. No principal
///   type bypasses this.
pub(crate) fn decide_write_scope(
    policy: &dyn WritePolicy,
    layer: &LayerId,
    tier: &TierName,
    user: &AuthenticatedUser,
) -> Result<WriteScopeDecision, WriteError> {
    match policy.write_scope(tier)? {
        WriteScope::Own => Ok(WriteScopeDecision::RequireOwnLayer),
        WriteScope::ServiceOnly => {
            if user.principal_type.is_service_or_engine() {
                Ok(WriteScopeDecision::Authorized(None))
            } else {
                Err(WriteError::Forbidden(format!(
                    "access denied: tier `{tier}` write_scope is service-only; \
                     interactive user `{}` cannot write to layer `{layer}`",
                    user.identity
                )))
            }
        }
        WriteScope::Explicit => {
            // Only write-capability grants authorize a write. A certify-only grant confers no content-write
            // authority.
            match policy
                .write_grants(layer)?
                .into_iter()
                .find(|g| g.capability == GrantCapability::Write && grant_matches(g, user))
            {
                Some(grant) => Ok(WriteScopeDecision::Authorized(Some(grant))),
                None => Err(WriteError::Forbidden(format!(
                    "access denied: tier `{tier}` write_scope is explicit; \
                     principal `{}` has no matching grant on layer `{layer}`",
                    user.identity
                ))),
            }
        }
    }
}

/// The refusal for a write to a layer that is not the principal's own.
pub(crate) fn not_own_layer_message(user: &AuthenticatedUser, layer: &str) -> String {
    format!(
        "access denied: user `{}` cannot write to layer `{layer}`",
        user.identity
    )
}

/// Why a write to a routed layer is allowed.
#[derive(Debug, Clone)]
pub(crate) enum WriteVerdict {
    /// Auth is off, so nothing restricts the write.
    Unrestricted,
    /// The target is the principal's own layer.
    OwnLayer,
    /// A service principal wrote a `service-only` tier.
    ServiceOnly,
    /// An explicit grant authorized the write.
    ExplicitGrant(LayerGrant),
}

impl WriteVerdict {
    fn basis(&self) -> &'static str {
        match self {
            Self::Unrestricted => "unrestricted",
            Self::OwnLayer => "own-layer",
            Self::ServiceOnly => "service-only",
            Self::ExplicitGrant(_) => "explicit-grant",
        }
    }

    /// The grant that authorized the write, for the audit record.
    pub(crate) fn grant(&self) -> Option<&LayerGrant> {
        match self {
            Self::ExplicitGrant(grant) => Some(grant),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// Route resolution
// ---------------------------------------------------------------------------

/// Where a run's content came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RouteSource {
    /// A git checkout on a named branch.
    Branch(String),
    /// A git checkout with no branch.
    Detached,
    /// A run with no git checkout.
    NotAGitSource,
    /// An explicit tier that skips the rules.
    TargetTier(TierName),
}

impl RouteSource {
    /// Reads the wire form, refusing a branch name git would refuse and a tier name that cannot be one.
    pub(crate) fn from_dto(dto: &RouteSourceDto) -> Result<Self, RouteRefusal> {
        match dto {
            RouteSourceDto::Branch { name } => {
                validate_branch_name(name).map_err(RouteRefusal::InvalidInput)?;
                Ok(Self::Branch(name.clone()))
            }
            RouteSourceDto::Detached => Ok(Self::Detached),
            RouteSourceDto::NotAGitSource => Ok(Self::NotAGitSource),
            RouteSourceDto::TargetTier { tier } => TierName::new(tier)
                .map(Self::TargetTier)
                .map_err(|e| RouteRefusal::InvalidInput(format!("invalid tier name `{tier}`: {e}"))),
        }
    }

    fn describe(&self) -> String {
        match self {
            Self::Branch(name) => format!("branch `{name}`"),
            Self::Detached => "a detached HEAD".to_string(),
            Self::NotAGitSource => "a source outside git".to_string(),
            Self::TargetTier(tier) => format!("`--target-tier {tier}`"),
        }
    }
}

/// The facts a route resolves from.
pub(crate) struct RouteFacts<'a> {
    /// The routing rules, in evaluation order.
    pub rules: &'a [RoutingRule],
    pub hierarchy: &'a TierHierarchy,
    /// Every registered layer.
    pub layers: &'a [LayerRegistration],
    /// The layers the session may use. A routed layer outside this set cannot be written.
    pub active_layer_ids: &'a [LayerId],
    /// The selectors the repo asked for, before the server merged identity-derived values in.
    pub requested_selectors: &'a BTreeMap<String, BTreeSet<String>>,
    /// The repo's `[ingest.target]` selectors, one value per key. Empty when the repo names none. They pick the layer
    /// inside a shared tier in place of the requested selectors.
    pub write_target: &'a BTreeMap<String, String>,
    /// The principal's own layer, the identity-tier target.
    pub own_layer: &'a LayerId,
    /// The authenticated principal. `None` means nothing restricts writes.
    pub principal: Option<&'a AuthenticatedUser>,
    pub policy: &'a dyn WritePolicy,
}

/// A resolved route: the layer, why it was chosen, and why the write to it is allowed.
#[derive(Debug, Clone)]
pub(crate) struct ResolvedRoute {
    pub layer_id: LayerId,
    pub tier: TierName,
    /// The rule that matched. `None` when no rule applied or an explicit tier skipped them.
    pub rule: Option<RoutingRule>,
    pub verdict: WriteVerdict,
    /// True when the target is the principal's own layer, which keeps get-or-create.
    pub identity_target: bool,
}

impl ResolvedRoute {
    pub(crate) fn to_response(&self) -> RouteResolveResponse {
        RouteResolveResponse {
            layer_id: self.layer_id.clone(),
            tier: self.tier.to_string(),
            rule: self.rule.as_ref().map(rule_to_dto),
            authorization: RouteAuthorizationDto {
                basis: self.verdict.basis().to_string(),
                grant_id: self.verdict.grant().map(|g| g.grant_id.clone()),
            },
            identity_target: self.identity_target,
            // Every server that resolves a route also reads the repo-scoped doc ID forms and runs the form migration.
            repo_scoped_doc_ids: true,
            // Every server that resolves a route also scans the `cites` entries of a chunk's metadata.
            scans_cites: true,
            // Every server that resolves a route also runs the widened form-migration step and records alias forms.
            retires_identity_forms: true,
            // Every server that resolves a route also writes the source coordinates and records skip entry versions.
            source_coordinates: true,
            // Every server that resolves a route also takes the run-start and run-completion requests of a listing.
            source_listings: true,
            // Every server that resolves a route also keeps listing history: lineages, the protecting set and absence.
            listing_history: true,
            // The route knows the target. The records belong to the caller that asked for them.
            catch_up: None,
        }
    }
}

pub(crate) fn rule_to_dto(rule: &RoutingRule) -> RoutingRuleDto {
    RoutingRuleDto {
        position: rule.position,
        kind: rule.pattern.kind().to_string(),
        branch: rule.pattern.branch_name().map(str::to_string),
        target_tier: rule.target_tier.to_string(),
    }
}

/// A layer in the target tier that is active in the session, shown when a route finds none or several.
///
/// Layers outside the session are never shown. They are counted only, so an error does not reveal layers the
/// principal cannot see.
#[derive(Debug, Clone)]
pub(crate) struct CandidateLayer {
    pub layer_id: LayerId,
    pub selectors: BTreeMap<String, String>,
}

/// What a refusal says about the route it refused.
#[derive(Debug, Clone)]
pub(crate) struct RouteContext {
    source: String,
    rule: Option<RoutingRule>,
    tier: TierName,
    identity_tier: TierName,
}

impl RouteContext {
    fn summary(&self) -> String {
        match &self.rule {
            Some(rule) => format!("{} was routed by {rule} to tier `{}`", self.source, self.tier),
            None => format!("{} was routed to tier `{}`", self.source, self.tier),
        }
    }

    fn override_remedy(&self) -> String {
        format!(
            "write to your own layer instead with `--target-tier {}`",
            self.identity_tier
        )
    }
}

/// Why no route was produced.
#[derive(Debug, Clone)]
pub(crate) enum RouteRefusal {
    /// The input is malformed.
    InvalidInput(String),
    /// A default-branch rule was reached and the repo names no default branch.
    DefaultBranchMissing { rule: RoutingRule, branch: String },
    /// A detached run cannot be routed while a rule targets a non-identity tier.
    DetachedNeedsBranch { rule: RoutingRule },
    /// The repo's `[ingest.target]` is not usable: it names a key that never counts, or a value the repo does not
    /// request.
    WriteTargetInvalid { reason: String },
    /// The repo requests several values for a key and names no `[ingest.target]`, so no one layer can be chosen.
    WriteTargetNeeded { key: String, values: BTreeSet<String> },
    /// `--target-tier` names a tier the database does not have.
    UnknownTier { tier: TierName, known: Vec<String> },
    /// The target tier holds no layer that matches.
    NoLayer {
        ctx: RouteContext,
        tried: BTreeMap<String, BTreeSet<String>>,
        /// The tier's layers that are active in the session.
        candidates: Vec<CandidateLayer>,
        /// How many of the tier's layers are outside the session.
        inactive: usize,
    },
    /// The target tier holds several matching layers.
    Ambiguous {
        ctx: RouteContext,
        tried: BTreeMap<String, BTreeSet<String>>,
        matches: Vec<CandidateLayer>,
    },
    /// The principal may not write the routed layer.
    Forbidden { ctx: RouteContext, reason: String },
    /// An ingesting client sent no routing input to a database that routes by branch.
    ClientTooOld,
    /// A batch declared a target that the server no longer resolves to.
    TargetChanged { declared: LayerId, resolved: LayerId },
    /// A registry or engine failure.
    Internal(String),
}

impl RouteRefusal {
    /// The error text, with the remedies that apply.
    pub(crate) fn message(&self) -> String {
        match self {
            Self::InvalidInput(reason) => reason.clone(),
            Self::DefaultBranchMissing { rule, branch } => format!(
                "branch `{branch}` reached {rule}, which uses the default-branch token, but this repo names no \
                 default branch. Add a `default_branch` field to the repo's `.elastane.toml`."
            ),
            Self::DetachedNeedsBranch { rule } => format!(
                "this run has a detached HEAD, and {rule} targets a non-identity tier, so the branch is unknown. \
                 Pass `--branch <name>` to declare the branch, or `--target-tier <tier>` to skip the rules."
            ),
            Self::WriteTargetInvalid { reason } => format!("the repo's `[ingest.target]` cannot be used: {reason}"),
            Self::WriteTargetNeeded { key, values } => format!(
                "the repo requests several values for the selector `{key}` ({}), so one layer cannot be chosen from \
                 them. Add an `[ingest.target]` table to the repo's `.elastane.toml` that names one value for `{key}`, \
                 such as `{key} = \"{}\"`.",
                values.iter().cloned().collect::<Vec<_>>().join(", "),
                values.iter().next().map(String::as_str).unwrap_or("value"),
            ),
            Self::UnknownTier { tier, known } => {
                format!("tier `{tier}` is not in the hierarchy (tiers: {})", known.join(", "))
            }
            Self::NoLayer {
                ctx,
                tried,
                candidates,
                inactive,
            } => format!(
                "{}, but tier `{}` has no layer that is active in this session and matches the requested \
                 selectors {}. Active layers in the tier: {}. {inactive} more layer(s) in the tier are not active \
                 in this session. To fix it, create the layer with `elastane shared-layer create`, correct the \
                 selectors in `.elastane.toml`, or {}.",
                ctx.summary(),
                ctx.tier,
                describe_selectors(tried),
                describe_candidates(candidates),
                ctx.override_remedy(),
            ),
            Self::Ambiguous { ctx, tried, matches } => format!(
                "{}, but {} layers in tier `{}` match the requested selectors {}: {}. Narrow the selectors in \
                 `.elastane.toml` so one layer matches, or {}.",
                ctx.summary(),
                matches.len(),
                ctx.tier,
                describe_selectors(tried),
                describe_candidates(matches),
                ctx.override_remedy(),
            ),
            Self::Forbidden { ctx, reason } => format!(
                "{}, and the write is not allowed: {reason}. To fix it, run the job under a service token, grant \
                 the principal write access with `elastane policy grant`, or {}.",
                ctx.summary(),
                ctx.override_remedy(),
            ),
            Self::ClientTooOld => "this database routes ingestion by branch, and this client sent no routing input. \
                 Upgrade the elastane CLI. A proxy that blocks `/route/resolve` can cause this too."
                .to_string(),
            Self::TargetChanged { declared, resolved } => format!(
                "the batch declares routing target layer `{declared}`, but the server now resolves layer \
                 `{resolved}`. A routing rule, a grant, or the layers changed during the run. Run the ingest again."
            ),
            Self::Internal(reason) => reason.clone(),
        }
    }
}

/// Refuses an ingestion run that sent no routing input once a rule targets a non-identity tier.
///
/// Such a client would write the identity layer whatever the rules say. Batches that are not ingestion runs, such as
/// `memory add` and the MCP bridge, are unaffected.
pub(crate) fn check_ingest_gate(
    registry: &LayerRegistry,
    is_ingestion_run: bool,
    has_routing_input: bool,
) -> Result<(), RouteRefusal> {
    if !is_ingestion_run || has_routing_input {
        return Ok(());
    }
    let gated = registry
        .has_non_identity_routing_rule()
        .map_err(|e| RouteRefusal::Internal(e.to_string()))?;
    if gated { Err(RouteRefusal::ClientTooOld) } else { Ok(()) }
}

/// Rejects a batch whose declared target differs from what the server resolves now.
pub(crate) fn check_declared_target(declared: &LayerId, resolved: &LayerId) -> Result<(), RouteRefusal> {
    if declared == resolved {
        Ok(())
    } else {
        Err(RouteRefusal::TargetChanged {
            declared: declared.clone(),
            resolved: resolved.clone(),
        })
    }
}

fn describe_selectors(selectors: &BTreeMap<String, BTreeSet<String>>) -> String {
    if selectors.is_empty() {
        return "{} (none)".to_string();
    }
    let pairs: Vec<String> = selectors
        .iter()
        .map(|(key, values)| format!("{key}=[{}]", values.iter().cloned().collect::<Vec<_>>().join(", ")))
        .collect();
    format!("{{{}}}", pairs.join(", "))
}

fn describe_candidates(layers: &[CandidateLayer]) -> String {
    if layers.is_empty() {
        return "none".to_string();
    }
    layers
        .iter()
        .map(|layer| {
            let selectors: Vec<String> = layer.selectors.iter().map(|(k, v)| format!("{k}={v}")).collect();
            format!("`{}` ({})", layer.layer_id, selectors.join(", "))
        })
        .collect::<Vec<_>>()
        .join("; ")
}

/// Whether the layer's own selectors are all satisfied by the requested values.
fn selectors_satisfied(layer: &BTreeMap<String, String>, requested: &BTreeMap<String, BTreeSet<String>>) -> bool {
    layer
        .iter()
        .all(|(key, value)| requested.get(key).is_some_and(|values| values.contains(value)))
}

/// Resolves the layer a run writes to and decides whether the principal may write it.
///
/// Rules apply in order. The default-branch token matches only a branch named like the repo's `default_branch`. The
/// catch-all matches a named branch and never a detached or non-git run. A detached run fails once any rule targets
/// a non-identity tier. A run no rule matches goes to the principal's own layer.
pub(crate) fn resolve_route(
    facts: &RouteFacts<'_>,
    source: &RouteSource,
    default_branch: Option<&str>,
) -> Result<ResolvedRoute, RouteRefusal> {
    let identity_tier = facts.hierarchy.identity_tier();
    let default_branch = default_branch.map(str::trim).filter(|value| !value.is_empty());

    // A write target that the repo does not request is a config error whatever tier the run reaches.
    check_write_target(facts.write_target, facts.requested_selectors)?;

    // The identity target is written as the principal's own layer. A registered layer in another tier would send an
    // identity-target run to a shared layer, so refuse it. A layer that does not exist yet is created by the
    // get-or-create seam in the identity tier.
    if let Some(own) = facts.layers.iter().find(|layer| layer.layer_id == *facts.own_layer)
        && own.tier != *identity_tier
    {
        return Err(RouteRefusal::Internal(format!(
            "the principal's own layer `{}` is in tier `{}`, not the identity tier `{identity_tier}`",
            own.layer_id, own.tier
        )));
    }

    let (tier, rule) = match source {
        RouteSource::TargetTier(tier) => {
            if !facts.hierarchy.contains(tier) {
                return Err(RouteRefusal::UnknownTier {
                    tier: tier.clone(),
                    known: facts.hierarchy.iter().map(|t| t.to_string()).collect(),
                });
            }
            (tier.clone(), None)
        }
        RouteSource::Detached => {
            if let Some(rule) = facts.rules.iter().find(|r| r.target_tier != *identity_tier) {
                return Err(RouteRefusal::DetachedNeedsBranch { rule: rule.clone() });
            }
            (identity_tier.clone(), None)
        }
        RouteSource::NotAGitSource => (identity_tier.clone(), None),
        RouteSource::Branch(name) => match match_branch(facts.rules, name, default_branch)? {
            Some(rule) => (rule.target_tier.clone(), Some(rule.clone())),
            None => (identity_tier.clone(), None),
        },
    };

    let ctx = RouteContext {
        source: source.describe(),
        rule: rule.clone(),
        tier: tier.clone(),
        identity_tier: identity_tier.clone(),
    };
    let identity_target = tier == *identity_tier;

    let layer_id = if identity_target {
        facts.own_layer.clone()
    } else {
        pick_layer(facts, &tier, &ctx)?
    };

    let verdict = authorize(facts, &layer_id, &tier, identity_target, &ctx)?;
    Ok(ResolvedRoute {
        layer_id,
        tier,
        rule,
        verdict,
        identity_target,
    })
}

/// The first rule that matches a named branch.
fn match_branch<'a>(
    rules: &'a [RoutingRule],
    name: &str,
    default_branch: Option<&str>,
) -> Result<Option<&'a RoutingRule>, RouteRefusal> {
    for rule in rules {
        let matched = match &rule.pattern {
            RoutePattern::Branch(literal) => literal == name,
            RoutePattern::DefaultBranch => match default_branch {
                Some(default) => default == name,
                None => {
                    return Err(RouteRefusal::DefaultBranchMissing {
                        rule: rule.clone(),
                        branch: name.to_string(),
                    });
                }
            },
            RoutePattern::CatchAll => true,
        };
        if matched {
            return Ok(Some(rule));
        }
    }
    Ok(None)
}

/// Checks the repo's `[ingest.target]` against the selectors the repo requested.
///
/// The target must name only keys that count for routing, and only values the repo requests. A target outside the
/// requested set would pick a layer the session was never activated for.
fn check_write_target(
    write_target: &BTreeMap<String, String>,
    requested: &BTreeMap<String, BTreeSet<String>>,
) -> Result<(), RouteRefusal> {
    for (key, value) in write_target {
        if ROUTING_EXCLUDED_SELECTOR_KEYS.contains(&key.as_str()) {
            return Err(RouteRefusal::WriteTargetInvalid {
                reason: format!(
                    "`{key}` never counts for routing. Remove it. Keys that never count: {}",
                    ROUTING_EXCLUDED_SELECTOR_KEYS.join(", ")
                ),
            });
        }
        if !requested.get(key).is_some_and(|values| values.contains(value)) {
            let requested_values = requested
                .get(key)
                .map(|values| values.iter().cloned().collect::<Vec<_>>().join(", "))
                .unwrap_or_else(|| "none".to_string());
            return Err(RouteRefusal::WriteTargetInvalid {
                reason: format!(
                    "`{key} = \"{value}\"` is not among the values the repo requests under `[project.selectors]` \
                     (requested: {requested_values})"
                ),
            });
        }
    }
    Ok(())
}

/// The selectors that choose a layer in a shared tier.
///
/// The repo's `[ingest.target]` when it has one. Otherwise the requested selectors, when every one that counts has a
/// single value. A key with several values has no one layer to pick, so the run fails and names it.
fn selectors_for_layer(facts: &RouteFacts<'_>) -> Result<BTreeMap<String, BTreeSet<String>>, RouteRefusal> {
    if !facts.write_target.is_empty() {
        return Ok(facts
            .write_target
            .iter()
            .map(|(key, value)| (key.clone(), BTreeSet::from([value.clone()])))
            .collect());
    }
    let mut tried = BTreeMap::new();
    for (key, values) in facts.requested_selectors {
        if ROUTING_EXCLUDED_SELECTOR_KEYS.contains(&key.as_str()) {
            continue;
        }
        if values.len() != 1 {
            return Err(RouteRefusal::WriteTargetNeeded {
                key: key.clone(),
                values: values.clone(),
            });
        }
        tried.insert(key.clone(), values.clone());
    }
    Ok(tried)
}

/// The one layer in `tier` that is active and whose selectors the chosen ones satisfy.
///
/// The `user` and `language` keys do not count. A layer that requires either can never match.
fn pick_layer(facts: &RouteFacts<'_>, tier: &TierName, ctx: &RouteContext) -> Result<LayerId, RouteRefusal> {
    let tried = selectors_for_layer(facts)?;

    let in_tier = || facts.layers.iter().filter(|layer| layer.tier == *tier);
    let candidates: Vec<CandidateLayer> = in_tier()
        .filter(|layer| facts.active_layer_ids.contains(&layer.layer_id))
        .map(|layer| CandidateLayer {
            layer_id: layer.layer_id.clone(),
            selectors: layer.selectors.clone(),
        })
        .collect();
    let inactive = in_tier().count() - candidates.len();
    let mut matches: Vec<CandidateLayer> = candidates
        .iter()
        .filter(|layer| selectors_satisfied(&layer.selectors, &tried))
        .cloned()
        .collect();

    match matches.len() {
        0 => Err(RouteRefusal::NoLayer {
            ctx: ctx.clone(),
            tried,
            candidates,
            inactive,
        }),
        1 => Ok(matches.remove(0).layer_id),
        _ => Err(RouteRefusal::Ambiguous {
            ctx: ctx.clone(),
            tried,
            matches,
        }),
    }
}

/// Decides whether the principal may write the routed layer.
///
/// A routed non-identity layer is always checked. Only the principal's own layer may not exist yet, and then the
/// get-or-create seam provisions it for the principal alone.
fn authorize(
    facts: &RouteFacts<'_>,
    layer_id: &LayerId,
    tier: &TierName,
    identity_target: bool,
    ctx: &RouteContext,
) -> Result<WriteVerdict, RouteRefusal> {
    let Some(user) = facts.principal else {
        return Ok(WriteVerdict::Unrestricted);
    };
    let registered = facts.layers.iter().any(|layer| layer.layer_id == *layer_id);
    if identity_target && !registered {
        return Ok(WriteVerdict::OwnLayer);
    }
    let forbidden = |reason: String| RouteRefusal::Forbidden {
        ctx: ctx.clone(),
        reason,
    };
    match decide_write_scope(facts.policy, layer_id, tier, user) {
        Err(WriteError::Forbidden(reason)) => Err(forbidden(reason)),
        Err(WriteError::Core(e)) => Err(RouteRefusal::Internal(e.to_string())),
        Ok(WriteScopeDecision::Authorized(Some(grant))) => Ok(WriteVerdict::ExplicitGrant(grant)),
        Ok(WriteScopeDecision::Authorized(None)) => Ok(WriteVerdict::ServiceOnly),
        Ok(WriteScopeDecision::RequireOwnLayer) => {
            if layer_id == facts.own_layer {
                Ok(WriteVerdict::OwnLayer)
            } else {
                Err(forbidden(not_own_layer_message(user, layer_id.as_str())))
            }
        }
    }
}

/// Resolves a route against a local database, with no session and no restriction on the principal.
///
/// Local mode trusts the OS user, as local writes do. The active set comes from the requested selectors through the
/// same activation code a session uses.
pub(crate) fn resolve_local_route(
    manager: &elastane_engine::DatabaseManager,
    requested_selectors: &BTreeMap<String, BTreeSet<String>>,
    write_target: &BTreeMap<String, String>,
    own_layer: &LayerId,
    source: &RouteSource,
    default_branch: Option<&str>,
) -> Result<ResolvedRoute, RouteRefusal> {
    let internal = |what: &str| RouteRefusal::Internal(format!("{what} is not loaded"));
    let hierarchy = manager.hierarchy().ok_or_else(|| internal("the tier hierarchy"))?;
    let registry = manager.registry().ok_or_else(|| internal("the registry"))?;
    let rules = registry
        .list_routing_rules()
        .map_err(|e| RouteRefusal::Internal(e.to_string()))?;
    let layers = registry
        .list_layers()
        .map_err(|e| RouteRefusal::Internal(e.to_string()))?;
    let activation = elastane_core::ActivationContext {
        selectors: requested_selectors.clone(),
        file_path: None,
    };
    let active = manager
        .resolve_active_layers(&activation, &elastane_core::ProjectActivationConfig::default())
        .map_err(|e| RouteRefusal::Internal(e.to_string()))?;
    let active_layer_ids: Vec<LayerId> = active.active_layers.iter().map(|l| l.layer_id.clone()).collect();
    let policy = RegistryPolicy {
        registry,
        identity_tier: hierarchy.identity_tier(),
    };
    resolve_route(
        &RouteFacts {
            rules: &rules,
            hierarchy,
            layers: &layers,
            active_layer_ids: &active_layer_ids,
            requested_selectors,
            write_target,
            own_layer,
            principal: None,
            policy: &policy,
        },
        source,
        default_branch,
    )
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use elastane_core::PrincipalType;

    use super::*;

    fn tier(name: &str) -> TierName {
        TierName::new(name).unwrap()
    }

    fn layer_id(id: &str) -> LayerId {
        LayerId::new(id).unwrap()
    }

    fn hierarchy() -> TierHierarchy {
        TierHierarchy::new(vec![tier("org"), tier("project"), tier("user")]).unwrap()
    }

    fn registration(id: &str, tier_name: &str, selectors: &[(&str, &str)]) -> LayerRegistration {
        LayerRegistration {
            layer_id: layer_id(id),
            name: id.to_string(),
            tier: tier(tier_name),
            created_at: 1,
            parent_layer_id: None,
            filename: format!("{id}.db"),
            selectors: selectors.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
        }
    }

    fn rule(position: usize, pattern: RoutePattern, target: &str) -> RoutingRule {
        RoutingRule {
            position,
            pattern,
            target_tier: tier(target),
        }
    }

    fn branch_rule(position: usize, name: &str, target: &str) -> RoutingRule {
        rule(position, RoutePattern::Branch(name.to_string()), target)
    }

    fn requested(pairs: &[(&str, &[&str])]) -> BTreeMap<String, BTreeSet<String>> {
        pairs
            .iter()
            .map(|(k, vs)| (k.to_string(), vs.iter().map(|v| v.to_string()).collect()))
            .collect()
    }

    #[derive(Default)]
    struct FakePolicy {
        scopes: HashMap<String, WriteScope>,
        grants: Vec<LayerGrant>,
    }

    impl WritePolicy for FakePolicy {
        fn write_scope(&self, tier: &TierName) -> elastane_core::Result<WriteScope> {
            Ok(self.scopes.get(tier.as_str()).copied().unwrap_or(WriteScope::Own))
        }

        fn write_grants(&self, layer: &LayerId) -> elastane_core::Result<Vec<LayerGrant>> {
            Ok(self.grants.iter().filter(|g| g.layer_id == *layer).cloned().collect())
        }
    }

    fn user(identity: &str, principal_type: PrincipalType) -> AuthenticatedUser {
        AuthenticatedUser {
            identity: identity.to_string(),
            principal_type,
            attributes: HashMap::new(),
        }
    }

    /// Two project layers and one org layer. The `alice` layer is the principal's own.
    struct Fixture {
        rules: Vec<RoutingRule>,
        hierarchy: TierHierarchy,
        layers: Vec<LayerRegistration>,
        active: Vec<LayerId>,
        requested: BTreeMap<String, BTreeSet<String>>,
        write_target: BTreeMap<String, String>,
        own: LayerId,
        principal: Option<AuthenticatedUser>,
        policy: FakePolicy,
    }

    impl Fixture {
        fn new(rules: Vec<RoutingRule>) -> Self {
            let layers = vec![
                registration("@shared/org/", "org", &[]),
                registration("@shared/project/project=web", "project", &[("project", "web")]),
                registration("@shared/project/project=api", "project", &[("project", "api")]),
                registration("alice", "user", &[("user", "alice")]),
            ];
            let active = layers.iter().map(|l| l.layer_id.clone()).collect();
            Self {
                rules,
                hierarchy: hierarchy(),
                layers,
                active,
                requested: requested(&[("project", &["web"]), ("user", &["alice"])]),
                write_target: BTreeMap::new(),
                own: layer_id("alice"),
                principal: None,
                policy: FakePolicy::default(),
            }
        }

        fn resolve(&self, source: RouteSource, default_branch: Option<&str>) -> Result<ResolvedRoute, RouteRefusal> {
            resolve_route(
                &RouteFacts {
                    rules: &self.rules,
                    hierarchy: &self.hierarchy,
                    layers: &self.layers,
                    active_layer_ids: &self.active,
                    requested_selectors: &self.requested,
                    write_target: &self.write_target,
                    own_layer: &self.own,
                    principal: self.principal.as_ref(),
                    policy: &self.policy,
                },
                &source,
                default_branch,
            )
        }

        fn branch(&self, name: &str, default_branch: Option<&str>) -> Result<ResolvedRoute, RouteRefusal> {
            self.resolve(RouteSource::Branch(name.to_string()), default_branch)
        }
    }

    #[test]
    fn an_own_layer_outside_the_identity_tier_fails_loudly() {
        let mut fx = Fixture::new(vec![]);
        fx.own = layer_id("@shared/project/project=web");
        let err = fx.branch("main", None).unwrap_err();
        assert!(matches!(err, RouteRefusal::Internal(_)));
        assert!(err.message().contains("identity tier"), "{}", err.message());
    }

    #[test]
    fn no_rules_route_everything_to_the_identity_layer() {
        let fx = Fixture::new(vec![]);
        for source in [
            RouteSource::Branch("main".to_string()),
            RouteSource::Detached,
            RouteSource::NotAGitSource,
        ] {
            let route = fx.resolve(source, None).unwrap();
            assert_eq!(route.layer_id, layer_id("alice"));
            assert!(route.identity_target);
            assert!(route.rule.is_none());
        }
    }

    #[test]
    fn a_literal_rule_routes_its_branch_to_the_matching_layer() {
        let fx = Fixture::new(vec![branch_rule(1, "main", "project")]);
        let route = fx.branch("main", None).unwrap();
        assert_eq!(route.layer_id, layer_id("@shared/project/project=web"));
        assert_eq!(route.tier, tier("project"));
        assert_eq!(route.rule.unwrap().position, 1);
        assert!(!route.identity_target);
    }

    #[test]
    fn a_branch_no_rule_matches_goes_to_the_identity_layer() {
        let fx = Fixture::new(vec![branch_rule(1, "main", "project")]);
        let route = fx.branch("feature/x", None).unwrap();
        assert_eq!(route.layer_id, layer_id("alice"));
        assert!(route.rule.is_none());
    }

    #[test]
    fn the_first_matching_rule_wins() {
        let fx = Fixture::new(vec![
            branch_rule(1, "main", "user"),
            rule(2, RoutePattern::CatchAll, "project"),
        ]);
        assert_eq!(fx.branch("main", None).unwrap().layer_id, layer_id("alice"));
        assert_eq!(
            fx.branch("other", None).unwrap().layer_id,
            layer_id("@shared/project/project=web")
        );
    }

    #[test]
    fn the_token_matches_the_default_branch_only() {
        let fx = Fixture::new(vec![rule(1, RoutePattern::DefaultBranch, "project")]);
        let hit = fx.branch("trunk", Some("trunk")).unwrap();
        assert_eq!(hit.tier, tier("project"));
        let miss = fx.branch("main", Some("trunk")).unwrap();
        assert!(miss.identity_target);
    }

    #[test]
    fn the_token_fails_loudly_without_a_default_branch() {
        let fx = Fixture::new(vec![rule(1, RoutePattern::DefaultBranch, "project")]);
        for value in [None, Some(""), Some("  ")] {
            let err = fx.branch("main", value).unwrap_err();
            assert!(matches!(err, RouteRefusal::DefaultBranchMissing { .. }));
            assert!(err.message().contains("default_branch"), "{}", err.message());
            assert!(err.message().contains(".elastane.toml"), "{}", err.message());
        }
    }

    #[test]
    fn a_literal_rule_before_the_token_wins_without_a_default_branch() {
        let fx = Fixture::new(vec![
            branch_rule(1, "main", "project"),
            rule(2, RoutePattern::DefaultBranch, "project"),
        ]);
        assert!(fx.branch("main", None).is_ok());
        assert!(fx.branch("other", None).is_err());
    }

    #[test]
    fn the_token_never_matches_detached_or_non_git_runs() {
        let fx = Fixture::new(vec![rule(1, RoutePattern::DefaultBranch, "user")]);
        assert!(fx.resolve(RouteSource::NotAGitSource, None).is_ok());
        assert!(fx.resolve(RouteSource::Detached, None).is_ok());
    }

    #[test]
    fn the_catch_all_matches_named_branches_only() {
        let fx = Fixture::new(vec![rule(1, RoutePattern::CatchAll, "project")]);
        assert_eq!(fx.branch("anything", None).unwrap().tier, tier("project"));
        let non_git = fx.resolve(RouteSource::NotAGitSource, None).unwrap();
        assert!(non_git.identity_target);
        assert!(non_git.rule.is_none());
    }

    #[test]
    fn a_detached_run_fails_once_a_rule_targets_a_non_identity_tier() {
        for rules in [
            vec![branch_rule(1, "main", "project")],
            vec![rule(1, RoutePattern::DefaultBranch, "project")],
            vec![rule(1, RoutePattern::CatchAll, "project")],
            vec![branch_rule(1, "dev", "user"), branch_rule(2, "main", "project")],
        ] {
            let fx = Fixture::new(rules);
            let err = fx.resolve(RouteSource::Detached, Some("main")).unwrap_err();
            assert!(matches!(err, RouteRefusal::DetachedNeedsBranch { .. }));
            assert!(err.message().contains("--branch"), "{}", err.message());
            assert!(err.message().contains("--target-tier"), "{}", err.message());
        }
    }

    #[test]
    fn a_detached_run_routes_as_today_when_every_rule_targets_the_identity_tier() {
        let fx = Fixture::new(vec![branch_rule(1, "main", "user")]);
        let route = fx.resolve(RouteSource::Detached, None).unwrap();
        assert_eq!(route.layer_id, layer_id("alice"));
    }

    #[test]
    fn a_non_git_source_goes_to_the_identity_layer_despite_shared_rules() {
        let fx = Fixture::new(vec![rule(1, RoutePattern::CatchAll, "project")]);
        let route = fx.resolve(RouteSource::NotAGitSource, None).unwrap();
        assert_eq!(route.layer_id, layer_id("alice"));
    }

    #[test]
    fn an_explicit_tier_skips_the_rules() {
        let fx = Fixture::new(vec![branch_rule(1, "main", "org")]);
        let route = fx.resolve(RouteSource::TargetTier(tier("project")), None).unwrap();
        assert_eq!(route.layer_id, layer_id("@shared/project/project=web"));
        assert!(route.rule.is_none());
        let identity = fx.resolve(RouteSource::TargetTier(tier("user")), None).unwrap();
        assert_eq!(identity.layer_id, layer_id("alice"));
        assert!(identity.identity_target);
    }

    #[test]
    fn an_explicit_tier_bypasses_the_detached_gate() {
        let fx = Fixture::new(vec![branch_rule(1, "main", "project")]);
        assert!(fx.resolve(RouteSource::TargetTier(tier("project")), None).is_ok());
    }

    #[test]
    fn an_explicit_tier_outside_the_hierarchy_is_refused() {
        let fx = Fixture::new(vec![]);
        let err = fx.resolve(RouteSource::TargetTier(tier("nope")), None).unwrap_err();
        assert!(matches!(err, RouteRefusal::UnknownTier { .. }));
        assert!(err.message().contains("org, project, user"), "{}", err.message());
    }

    #[test]
    fn a_tier_with_no_matching_layer_lists_the_candidates_and_the_selectors_tried() {
        let mut fx = Fixture::new(vec![branch_rule(1, "main", "project")]);
        fx.requested = requested(&[("project", &["other"]), ("user", &["alice"])]);
        let err = fx.branch("main", None).unwrap_err();
        let message = err.message();
        assert!(matches!(err, RouteRefusal::NoLayer { .. }));
        assert!(message.contains("branch `main`"), "{message}");
        assert!(message.contains("rule 1 (branch main -> project)"), "{message}");
        assert!(message.contains("project=[other]"), "{message}");
        assert!(!message.contains("user=["), "{message}");
        assert!(message.contains("@shared/project/project=web"), "{message}");
        assert!(message.contains("@shared/project/project=api"), "{message}");
        assert!(message.contains("elastane shared-layer create"), "{message}");
        assert!(message.contains("--target-tier user"), "{message}");
    }

    #[test]
    fn a_layer_outside_the_session_does_not_match() {
        let mut fx = Fixture::new(vec![branch_rule(1, "main", "project")]);
        fx.active.retain(|id| id.as_str() != "@shared/project/project=web");
        let err = fx.branch("main", None).unwrap_err();
        assert!(matches!(err, RouteRefusal::NoLayer { .. }));
        let message = err.message();
        // The layer outside the session is counted and never named.
        assert!(message.contains("1 more layer(s)"), "{message}");
        assert!(!message.contains("project=web"), "{message}");
        assert!(message.contains("@shared/project/project=api"), "{message}");
    }

    #[test]
    fn several_matching_layers_are_ambiguous() {
        // A layer with no selectors beside `project=web` matches the same request. The registry refuses to create
        // such a pair, so this is a database that predates that check.
        let mut fx = Fixture::new(vec![branch_rule(1, "main", "project")]);
        fx.layers.push(registration("@shared/project/", "project", &[]));
        fx.active = fx.layers.iter().map(|l| l.layer_id.clone()).collect();
        let err = fx.branch("main", None).unwrap_err();
        let message = err.message();
        assert!(matches!(err, RouteRefusal::Ambiguous { .. }));
        assert!(message.contains("2 layers"), "{message}");
        assert!(message.contains("project=web"), "{message}");
    }

    #[test]
    fn several_requested_values_need_a_write_target_and_the_error_names_the_key() {
        let mut fx = Fixture::new(vec![branch_rule(1, "main", "project")]);
        fx.requested = requested(&[("project", &["web", "api"])]);
        let err = fx.branch("main", None).unwrap_err();
        let message = err.message();
        assert!(matches!(err, RouteRefusal::WriteTargetNeeded { .. }));
        assert!(message.contains("`project`"), "{message}");
        assert!(message.contains("[ingest.target]"), "{message}");
        assert!(message.contains("api, web"), "{message}");
    }

    #[test]
    fn a_write_target_lets_a_repo_that_requests_several_values_route() {
        let mut fx = Fixture::new(vec![branch_rule(1, "main", "project")]);
        fx.requested = requested(&[("project", &["web", "api"])]);
        fx.write_target = BTreeMap::from([("project".to_string(), "api".to_string())]);
        let route = fx.branch("main", None).unwrap();
        assert_eq!(route.layer_id, layer_id("@shared/project/project=api"));
    }

    #[test]
    fn a_write_target_that_the_repo_does_not_request_is_refused_whatever_the_tier() {
        let mut fx = Fixture::new(vec![]);
        fx.requested = requested(&[("project", &["web"])]);
        fx.write_target = BTreeMap::from([("project".to_string(), "api".to_string())]);
        // An identity-tier run is refused too: the committed config is wrong either way.
        let err = fx.branch("main", None).unwrap_err();
        assert!(
            matches!(err, RouteRefusal::WriteTargetInvalid { .. }),
            "{}",
            err.message()
        );
        assert!(err.message().contains("project = \"api\""), "{}", err.message());
        assert!(err.message().contains("requested: web"), "{}", err.message());
    }

    #[test]
    fn a_write_target_never_names_the_user_or_language_keys() {
        let mut fx = Fixture::new(vec![branch_rule(1, "main", "project")]);
        for key in ["user", "language"] {
            fx.requested = requested(&[("project", &["web"]), (key, &["x"])]);
            fx.write_target = BTreeMap::from([(key.to_string(), "x".to_string())]);
            let err = fx.branch("main", None).unwrap_err();
            assert!(matches!(err, RouteRefusal::WriteTargetInvalid { .. }));
            assert!(err.message().contains(key), "{}", err.message());
        }
    }

    #[test]
    fn a_write_target_replaces_the_requested_set_when_it_picks_the_layer() {
        let mut fx = Fixture::new(vec![branch_rule(1, "main", "project")]);
        fx.layers = vec![
            registration("alice", "user", &[("user", "alice")]),
            registration("web-ui", "project", &[("project", "web"), ("team", "ui")]),
            registration("web", "project", &[("project", "web")]),
        ];
        fx.active = fx.layers.iter().map(|l| l.layer_id.clone()).collect();
        fx.requested = requested(&[("project", &["web"]), ("team", &["ui"])]);
        // With no target, both layers match the requested set.
        assert!(matches!(
            fx.branch("main", None).unwrap_err(),
            RouteRefusal::Ambiguous { .. }
        ));
        // The target names only `project`, so the layer that also needs `team` no longer matches.
        fx.write_target = BTreeMap::from([("project".to_string(), "web".to_string())]);
        assert_eq!(fx.branch("main", None).unwrap().layer_id, layer_id("web"));
    }

    #[test]
    fn a_multi_valued_language_key_does_not_need_a_write_target() {
        let mut fx = Fixture::new(vec![branch_rule(1, "main", "project")]);
        fx.requested = requested(&[("project", &["web"]), ("language", &["rust", "go"])]);
        assert_eq!(
            fx.branch("main", None).unwrap().layer_id,
            layer_id("@shared/project/project=web")
        );
    }

    #[test]
    fn a_catch_all_selector_layer_matches_any_request() {
        let fx = Fixture::new(vec![branch_rule(1, "main", "org")]);
        let route = fx.branch("main", None).unwrap();
        assert_eq!(route.layer_id, layer_id("@shared/org/"));
    }

    #[test]
    fn the_user_and_language_keys_do_not_count() {
        let mut fx = Fixture::new(vec![branch_rule(1, "main", "project")]);
        fx.layers = vec![
            registration("alice", "user", &[("user", "alice")]),
            registration("by-user", "project", &[("user", "alice")]),
            registration("by-language", "project", &[("language", "rust")]),
            registration("plain", "project", &[("project", "web")]),
        ];
        fx.active = fx.layers.iter().map(|l| l.layer_id.clone()).collect();
        fx.requested = requested(&[("project", &["web"]), ("user", &["alice"]), ("language", &["rust"])]);
        let route = fx.branch("main", None).unwrap();
        assert_eq!(route.layer_id, layer_id("plain"));
    }

    #[test]
    fn auth_off_leaves_a_routed_write_unrestricted() {
        let fx = Fixture::new(vec![branch_rule(1, "main", "project")]);
        let route = fx.branch("main", None).unwrap();
        assert!(matches!(route.verdict, WriteVerdict::Unrestricted));
    }

    #[test]
    fn an_interactive_principal_is_refused_by_a_service_only_tier_with_remedies() {
        let mut fx = Fixture::new(vec![branch_rule(1, "main", "project")]);
        fx.principal = Some(user("alice", PrincipalType::Interactive));
        fx.policy.scopes.insert("project".to_string(), WriteScope::ServiceOnly);
        let err = fx.branch("main", None).unwrap_err();
        let message = err.message();
        assert!(matches!(err, RouteRefusal::Forbidden { .. }));
        assert!(message.contains("service-only"), "{message}");
        assert!(message.contains("service token"), "{message}");
        assert!(message.contains("elastane policy grant"), "{message}");
        assert!(message.contains("--target-tier user"), "{message}");
        assert!(message.contains("rule 1"), "{message}");
    }

    #[test]
    fn a_service_principal_is_authorized_by_a_service_only_tier() {
        let mut fx = Fixture::new(vec![branch_rule(1, "main", "project")]);
        fx.principal = Some(user("ci", PrincipalType::Service));
        fx.policy.scopes.insert("project".to_string(), WriteScope::ServiceOnly);
        let route = fx.branch("main", None).unwrap();
        assert!(matches!(route.verdict, WriteVerdict::ServiceOnly));
    }

    #[test]
    fn an_explicit_scope_needs_a_matching_grant_and_reports_it() {
        let mut fx = Fixture::new(vec![branch_rule(1, "main", "project")]);
        fx.principal = Some(user("alice", PrincipalType::Interactive));
        fx.policy.scopes.insert("project".to_string(), WriteScope::Explicit);
        assert!(matches!(
            fx.branch("main", None).unwrap_err(),
            RouteRefusal::Forbidden { .. }
        ));

        fx.policy.grants.push(LayerGrant {
            grant_id: "g1".to_string(),
            layer_id: layer_id("@shared/project/project=web"),
            capability: GrantCapability::Write,
            grantee_kind: GranteeKind::Identity,
            grantee_key: "identity".to_string(),
            grantee_value: "alice".to_string(),
            created_at: 1,
            created_by: "admin".to_string(),
        });
        let route = fx.branch("main", None).unwrap();
        assert_eq!(route.verdict.grant().unwrap().grant_id, "g1");
        let response = route.to_response();
        assert_eq!(response.authorization.basis, "explicit-grant");
        assert_eq!(response.authorization.grant_id.as_deref(), Some("g1"));
    }

    #[test]
    fn an_own_scope_tier_refuses_a_layer_that_is_not_the_principals() {
        let mut fx = Fixture::new(vec![branch_rule(1, "main", "project")]);
        fx.principal = Some(user("alice", PrincipalType::Interactive));
        let err = fx.branch("main", None).unwrap_err();
        assert!(matches!(err, RouteRefusal::Forbidden { .. }));
    }

    #[test]
    fn the_identity_target_is_authorized_as_the_principals_own_layer() {
        let mut fx = Fixture::new(vec![]);
        fx.principal = Some(user("alice", PrincipalType::Interactive));
        let route = fx.branch("main", None).unwrap();
        assert!(matches!(route.verdict, WriteVerdict::OwnLayer));
    }

    #[test]
    fn an_identity_layer_that_does_not_exist_yet_is_the_principals_to_create() {
        let mut fx = Fixture::new(vec![]);
        fx.principal = Some(user("alice", PrincipalType::Interactive));
        fx.layers.retain(|l| l.layer_id.as_str() != "alice");
        let route = fx.branch("main", None).unwrap();
        assert_eq!(route.layer_id, layer_id("alice"));
        assert!(matches!(route.verdict, WriteVerdict::OwnLayer));
    }

    #[test]
    fn a_missing_non_identity_layer_is_never_created() {
        let mut fx = Fixture::new(vec![branch_rule(1, "main", "project")]);
        fx.principal = Some(user("ci", PrincipalType::Service));
        fx.layers.retain(|l| l.tier != tier("project"));
        let err = fx.branch("main", None).unwrap_err();
        assert!(matches!(err, RouteRefusal::NoLayer { .. }));
    }

    #[test]
    fn a_local_route_derives_its_active_set_from_the_requested_selectors() {
        let dir = tempfile::tempdir().unwrap();
        let mut manager = elastane_engine::DatabaseManager::open_with_registry(dir.path(), hierarchy()).unwrap();
        for (id, tier_name, selectors) in [
            ("web", "project", vec![("project", "web")]),
            ("api", "project", vec![("project", "api")]),
            ("alice", "user", vec![("user", "alice")]),
        ] {
            let selectors = selectors.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
            manager
                .create_layer(&layer_id(id), id, &tier(tier_name), None, &selectors)
                .unwrap();
        }
        manager
            .registry()
            .unwrap()
            .add_routing_rule(None, RoutePattern::Branch("main".to_string()), &tier("project"))
            .unwrap();

        let own = layer_id("alice");
        let source = RouteSource::Branch("main".to_string());
        let no_target = BTreeMap::new();
        let route = |pairs: &[(&str, &[&str])]| {
            resolve_local_route(&manager, &requested(pairs), &no_target, &own, &source, None)
        };

        let web = route(&[("project", &["web"])]).unwrap();
        assert_eq!(web.layer_id, layer_id("web"));
        assert!(matches!(web.verdict, WriteVerdict::Unrestricted));
        assert_eq!(route(&[("project", &["api"])]).unwrap().layer_id, layer_id("api"));

        // A request for both projects names no one layer, so it needs a write target.
        let both = route(&[("project", &["web", "api"])]).unwrap_err();
        assert!(
            matches!(both, RouteRefusal::WriteTargetNeeded { .. }),
            "{}",
            both.message()
        );
        let target = BTreeMap::from([("project".to_string(), "api".to_string())]);
        let chosen = resolve_local_route(
            &manager,
            &requested(&[("project", &["web", "api"])]),
            &target,
            &own,
            &source,
            None,
        )
        .unwrap();
        assert_eq!(chosen.layer_id, layer_id("api"));

        // With no selectors, neither project layer is in the active set.
        let none = route(&[]).unwrap_err();
        assert!(
            matches!(none, RouteRefusal::NoLayer { inactive: 2, .. }),
            "{}",
            none.message()
        );
    }

    #[test]
    fn the_gate_and_the_declared_target_checks_refuse_with_their_own_text() {
        let stale = check_declared_target(&layer_id("a"), &layer_id("b")).unwrap_err();
        assert!(stale.message().contains("`a`") && stale.message().contains("`b`"));
        assert!(check_declared_target(&layer_id("a"), &layer_id("a")).is_ok());

        let dir = tempfile::tempdir().unwrap();
        let mut manager = elastane_engine::DatabaseManager::open_with_registry(dir.path(), hierarchy()).unwrap();
        // The hierarchy is stored with the first layer.
        manager
            .create_layer(&layer_id("alice"), "alice", &tier("user"), None, &BTreeMap::new())
            .unwrap();
        let registry = manager.registry().unwrap();
        assert!(check_ingest_gate(registry, true, false).is_ok());
        registry
            .add_routing_rule(None, RoutePattern::CatchAll, &tier("project"))
            .unwrap();
        let err = check_ingest_gate(registry, true, false).unwrap_err();
        assert!(err.message().contains("Upgrade"), "{}", err.message());
        assert!(err.message().contains("/route/resolve"), "{}", err.message());
        assert!(check_ingest_gate(registry, true, true).is_ok());
        assert!(check_ingest_gate(registry, false, false).is_ok());
    }

    #[test]
    fn the_wire_form_rejects_names_git_would_refuse() {
        for name in ["", "HEAD", "a b", "release/*"] {
            let dto = RouteSourceDto::Branch { name: name.to_string() };
            assert!(matches!(
                RouteSource::from_dto(&dto),
                Err(RouteRefusal::InvalidInput(_))
            ));
        }
        let ok = RouteSource::from_dto(&RouteSourceDto::Branch {
            name: "feature/x".to_string(),
        })
        .unwrap();
        assert_eq!(ok, RouteSource::Branch("feature/x".to_string()));
        assert!(matches!(
            RouteSource::from_dto(&RouteSourceDto::TargetTier { tier: String::new() }),
            Err(RouteRefusal::InvalidInput(_))
        ));
    }
}
