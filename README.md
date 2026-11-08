# Elastane

Layered knowledge management for coding agents, built on
[Grafeo](https://grafeo.dev).

Elastane runs as an MCP server that your coding agent (Claude Code, Cursor)
connects to for persistent, project-aware memory. Knowledge is organized into
hierarchical layers with federated search, conflict resolution, and
consensus-driven materialization.

## Key capabilities

- **Multi-layer memory** — isolate knowledge by scope (user, project, team,
  shared) with automatic priority-based ranking
- **Federated search** — text (BM25) and vector similarity across all active
  layers, fused with RRF and optional MMR diversity reranking
- **Consensus materialization** — promote agreed-upon facts from personal
  layers into shared knowledge automatically
- **Data ingestion** — bulk or incremental ingestion of markdown documents and
  git commit history
- **Auto-managed lifecycle** — `elastane connect` auto-creates the database and
  launches the server on demand; no manual daemon management needed

## Quick start

```sh
# 1. Install
cargo install --locked --path crates/elastane-cli

# 2. Set your embedding provider API key
export OPENAI_API_KEY="sk-..."

# 3. Initialize in your project
cd your-project
elastane init

# 4. Add the MCP JSON fragment to your agent config
#    (the init wizard prints it to stdout)
```

See [docs/getting-started.md](docs/getting-started.md) for the full
step-by-step onboarding guide.

## Documentation

- [Getting Started](docs/getting-started.md) — prerequisites, installation,
  first project setup
- [CLI Reference](docs/reference.md) — all commands, configuration files,
  troubleshooting
- [LLM Providers](docs/llm-providers.md) — supported embedding and extraction
  providers

Workflows:

- [Graph Queries](docs/workflows/graph-queries.md) — reachability, shortest
  path, absence, and ranking queries over the entity graph
- [Semantic Enrichment](docs/workflows/semantic-enrichment.md) — turning
  ingested chunks into a graph of facts, entities, and relations
- [Operator Inspection](docs/workflows/operator-inspection.md) — diagnosing
  ingestion runs, explaining search results, and tracing/reviewing graph
  knowledge
- [Central Knowledge Base](docs/workflows/central-knowledge-base.md) — running a
  shared central server with authoritative decrees and cross-database sync
- [Reviewed Knowledge](docs/workflows/reviewed-knowledge.md) — certifying facts as
  reviewed and validated, and retrieving only the reviewed subset

Architecture:

- [Access Control](docs/architecture/access-control.md) — authentication,
  per-tier scope policies, and how operations are classified
- [Audit](docs/architecture/audit.md) — what the timeline records, which
  entries sync serves, and which writes are exempt
- [Admin API](docs/architecture/admin-api.md) — the `/admin/*` surface,
  principal-type model, and bootstrap flow
- [MCP Tools](docs/architecture/mcp-tools.md) — catalog of the tools
  exposed to coding agents
- [Ingestion](docs/architecture/ingestion.md) — deterministic IDs,
  invocation provenance, local vs remote modes
- [Federated Search](docs/architecture/search.md) — per-layer and
  cross-layer fusion, MMR diversity

Operations:

- [Setting up OIDC / JWT authentication](docs/operations/oidc-setup.md)
- [Setting up remote ingestion](docs/operations/remote-ingestion-setup.md)
- [Ingesting an external wiki](docs/operations/wiki-connector-setup.md)
- [Migrating to a new embedding model](docs/operations/embedding-migration.md)
- [Migrating to deterministic ingest IDs](docs/operations/migrate-to-deterministic-ids.md)
- [Re-ingesting after the section cut change](docs/operations/reingest-after-section-cut-change.md)

Observability:

- [OTLP traces quickstart](docs/observability/otlp-quickstart.md) — run a
  local Jaeger in Docker, point `elastane serve` at it, view traces

## Architecture

Elastane is a Rust workspace with the following crates:

| Crate | Purpose |
|-------|---------|
| `elastane-core` | Layer trait, type definitions, tier hierarchy, templates |
| `elastane-layer` | Concrete `Layer` implementation backed by Grafeo |
| `elastane-engine` | Multi-layer orchestration: federated search, sync, materialization |
| `elastane-timeline` | Audit trail and change-data-capture |
| `elastane-query` | Type-safe GQL query builder |
| `elastane-protocol` | HTTP/JSON request-response DTOs |
| `elastane-inference` | Async embedding and extraction provider backends |
| `elastane-cli` | CLI binary and HTTP/MCP server |

## License

MIT
