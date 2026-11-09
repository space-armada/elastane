# Server Deployment

This guide covers platform-specific deployment of `elastane serve` on
systemd, Docker, Kubernetes, and launchd (macOS). It builds on
[server-setup.md](server-setup.md), which covers the conceptual path —
auth posture, terminating TLS at a reverse proxy, and the bootstrap-token
state machine. Read that first; this guide is the platform layer on top.

## Common ground

Everything below shares the same posture and mechanics. Read this section
once; each platform section then shows how to express it.

### Auth posture

Deploy with the **default authenticated posture** — no `--insecure`. On a
shared server, `--insecure` accepts anonymous data-plane reads and writes
and must never be used. See [server-setup.md "Choose the auth
posture"](server-setup.md#step-1-choose-the-auth-posture).

### Credential-injection principle

Secret material must never sit in plaintext on disk. Acceptable sources are
environment variables, an OS-native secret store (e.g. the macOS Keychain),
or an external secret manager. Each platform section below **leads with a
pattern that satisfies this** and flags the plaintext alternative as a last
resort or anti-pattern.

The provider keys the server may need at startup:

- `OPENAI_API_KEY` (and, as configured, `VOYAGE_API_KEY`,
  `MISTRAL_API_KEY`, or AWS credentials for Bedrock).
- `ELASTANE_BOOTSTRAP_TOKEN`, only during the one-time bootstrap (see
  [Bootstrap-token lifecycle](#bootstrap-token-lifecycle)).

The `ollama` embedding provider needs no key. It does need the Ollama server
named by `OLLAMA_HOST` (default `http://localhost:11434`) to be reachable and
serving the recorded model at serve start. Digest verification hard-fails
otherwise, and the server refuses to start.

### The file→env bridge

`elastane serve` reads provider keys **from environment variables only**,
and reads them **once at startup**. There is no `*_FILE`-style convention
that points the binary at a file path.

This matters because some of the strongest delivery mechanisms hand the
secret to the service as a **file**, not an env var:

- systemd `LoadCredential=` (file under `$CREDENTIALS_DIRECTORY`)
- Docker / Compose secrets (file under `/run/secrets`)
- Kubernetes `Secret` mounted as a `volumeMount` (file in the volume)

For those, a one-line shim in the entrypoint reads the file into the
expected variable and then `exec`s the binary so it inherits a clean
environment:

```sh
OPENAI_API_KEY="$(cat "$CREDENTIALS_DIRECTORY/openai")" \
    exec /usr/bin/elastane serve --db-dir /var/lib/elastane/db --bind 0.0.0.0:9090
```

The `exec` keeps the secret out of any persisted config and replaces the
shell so the server runs as PID 1 of its unit/container (clean signal
delivery). Env-delivered secrets (`--env-file`, `envFrom`/`secretKeyRef`,
systemd `EnvironmentFile=`) need **no** bridge — they already arrive as
environment variables.

### Credential rotation

Keys are read once during startup and held in memory for the process
lifetime; the server has no signal handler that re-reads them. **Rotate by
restarting** with the new value in place.

This is cheap because `elastane serve` installs a graceful-shutdown
handler: on `SIGTERM` (and `SIGINT`) it stops accepting new connections and
**drains in-flight requests** before exiting. So a `systemctl restart`,
`docker restart`, or Kubernetes rolling restart drains rather than drops —
and a rolling restart achieves zero-dropped-request rotation.

### Observability

- **Logs** go to **stderr** via `tracing`, human-readable by default.
  Opt into JSON for log-system ingestion with the global `--log-format
  json` flag or `ELASTANE_LOG_FORMAT=json`. Set verbosity with
  `ELASTANE_LOG` (full `EnvFilter` directives) or `-v` / `-vv`. Retrieve
  per platform with `journalctl -u`, `docker logs`, or `kubectl logs`.
- **Per-request spans** are named `http_request` and carry `method`,
  `route`, and `status`.
- **Metrics**: a Prometheus `/metrics` endpoint runs on a **separate
  listener** enabled by `--metrics-bind 127.0.0.1:9100`. This listener
  carries **no authentication** — do not expose it to untrusted networks;
  bind it to localhost or a private interface scraped by your collector.
- **Traces**: export OTLP with `--otlp-endpoint http://collector:4318`
  and `--otlp-sample-rate`. Export auth headers travel via
  `ELASTANE_OTLP_HEADERS` or `OTEL_EXPORTER_OTLP_HEADERS` (format
  `key1=val1,key2=val2`).

**Request-id correlation — known gap.** There is no `x-request-id`
response header today. A stable per-request id materializes only in the
OTLP trace context; with plain stderr logs you get the `http_request` span
fields but not a unique id tying a client call to a log line. For
correlation now, enable OTLP or parse the JSON-log span fields. A response
`x-request-id` header is a tracked follow-up.

### Health and readiness

`--health-bind <ADDR>` enables a dedicated health listener, separate from
both the data-plane (`--bind`) and metrics (`--metrics-bind`) listeners. It
is unauthenticated — access control is the operator-chosen bind plus the
network boundary, not bearer auth — and always a TCP bind even when the data
plane runs on a Unix socket. Omitting the flag leaves no health surface. The
examples below use `9110`; the port is operator-chosen.

It serves two endpoints:

- **`/healthz` (liveness)** → `200 ok`. Process-only; it never touches the
  database. A liveness failure tells the orchestrator to *restart*, and a
  bad database is not repaired by a restart — so database trouble must pull
  the instance from rotation (readiness), not crash-loop it.
- **`/readyz` (readiness)** → `200 ready` when a cheap runtime database read
  succeeds, or `503 not ready: database` when it fails. The read happens at
  request time, so it catches a database that opened at startup but has since
  gone unhealthy (lock lost, file removed). Providers are intentionally
  excluded: a provider-less server is a legitimate deployment, so a failed
  provider build does not fail readiness.

`/readyz` goes ready as soon as the database read succeeds and does **not**
require an admin token to exist, so health probes never block the two-step
[bootstrap](#bootstrap-token-lifecycle).

**Where to bind.** Kubernetes `httpGet` probes target the **Pod IP**, so k8s
must bind a routable interface (e.g. `0.0.0.0:9110`). Docker `HEALTHCHECK`
runs *inside* the container, and systemd / launchd probe locally, so a
loopback bind (`127.0.0.1:9110`) suffices there. Probing from inside an image
needs an HTTP client (`curl` or `wget`) on the `PATH`; minimal base images
may need one added.

### Bootstrap-token lifecycle

A fresh database has zero tokens, so `/admin/*` is unreachable. The
bootstrap escape hatch mints exactly one admin token and then closes
itself: it activates only while `ELASTANE_BOOTSTRAP_TOKEN` is set, the
bearer matches it, **and** the registry holds zero active tokens — so once
the first token exists, the hatch stays shut even if the env var remains
set (see [admin-api.md](../architecture/admin-api.md#the-bootstrap-escape-hatch)).

The two-step on **every** platform is therefore:

1. Start with `ELASTANE_BOOTSTRAP_TOKEN` set, mint the first admin token
   (the [server-setup.md bootstrap flow](server-setup.md#step-3-mint-the-first-admin-token-bootstrap-flow)).
2. **Remove the bootstrap token and restart.**

Removal is defense-in-depth, not a fix for a backdoor — the hatch already
self-closes after the first token. Removing it still matters: it prevents
the hatch *reopening* should every token later be revoked (zero active
tokens again), and it shortens the secret's lifetime in the long-running
process environment.

---

## systemd

Minimal unit at `/etc/systemd/system/elastane.service`:

```ini
[Unit]
Description=elastane server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=elastane
Group=elastane
# Deliver the provider key as a file readable only by this service, never
# echoed to journald. systemd places it at $CREDENTIALS_DIRECTORY/openai.
LoadCredential=openai:/etc/elastane/openai.key
# Bridge the file into the env var the binary reads, then exec.
ExecStart=/bin/sh -c 'OPENAI_API_KEY="$(cat "$CREDENTIALS_DIRECTORY/openai")" \
    exec /usr/bin/elastane serve --db-dir /var/lib/elastane/db \
    --bind 0.0.0.0:9090 --health-bind 127.0.0.1:9110'
Restart=on-failure
# Optional readiness gate: fail startup until /readyz reports ready.
ExecStartPost=/bin/sh -c 'for i in $(seq 1 30); do \
    curl -fsS http://127.0.0.1:9110/readyz && exit 0; sleep 1; done; exit 1'

[Install]
WantedBy=multi-user.target
```

```sh
systemctl daemon-reload
systemctl enable --now elastane.service
journalctl -u elastane -f
```

**Credential injection (best → acceptable).**

- **`LoadCredential=`** (above) is the lead pattern: the secret lives in a
  root-owned file, is exposed only to the running service under
  `$CREDENTIALS_DIRECTORY`, and never lands in the unit or the journal.
- **`systemd-creds`-encrypted** is the right answer when there is no
  external secret manager: encrypt the secret to the host with
  `systemd-creds encrypt` and reference it via `LoadCredential=` /
  `SetCredentialEncrypted=`, so even the on-disk file is ciphertext.
- **`EnvironmentFile=/etc/elastane/env`** (mode `0600`, owned by the
  service user) is the lowest acceptable tier — plaintext on disk but at
  least off the command line and out of any operator's shell profile. Never
  put secrets in `Environment=` lines; those are world-readable via
  `systemctl show`.

**Bootstrap lifecycle.** Add a drop-in carrying the bootstrap token:

```sh
mkdir -p /etc/systemd/system/elastane.service.d
printf '[Service]\nEnvironment=ELASTANE_BOOTSTRAP_TOKEN=%s\n' "$(openssl rand -hex 32)" \
    > /etc/systemd/system/elastane.service.d/bootstrap.conf
systemctl daemon-reload && systemctl restart elastane
```

Mint the first admin token, then remove the drop-in and restart so the unit
re-reads with the variable absent:

```sh
rm /etc/systemd/system/elastane.service.d/bootstrap.conf
systemctl daemon-reload && systemctl restart elastane
```

**Rotation.** Update the credential source and `systemctl restart elastane`
— the graceful handler drains in-flight requests.

**Health.** `Type=simple` + `Restart=on-failure` restarts on crash. The
binary does not call `sd_notify`, so `Type=notify` is unavailable; the
optional `ExecStartPost` above polls real readiness (`/readyz`, including a
runtime database read) instead of a bare TCP accept.

---

## Docker

`docker run` with an env file:

```sh
docker run -d --name elastane \
    -p 9090:9090 \
    -v /var/lib/elastane/db:/data \
    --env-file /etc/elastane/env \
    --restart unless-stopped \
    --health-cmd 'curl -fsS http://127.0.0.1:9110/readyz || exit 1' \
    --health-interval 10s \
    ghcr.io/example/elastane:latest \
    serve --db-dir /data --bind 0.0.0.0:9090 --health-bind 127.0.0.1:9110
```

A Compose stack using secrets (the stronger option):

```yaml
services:
  elastane:
    image: ghcr.io/example/elastane:latest
    ports:
      - "9090:9090"
    volumes:
      - /var/lib/elastane/db:/data
    secrets:
      - openai
    # Bridge the mounted secret file into the env var, then exec the server.
    entrypoint:
      - /bin/sh
      - -c
      - 'OPENAI_API_KEY="$(cat /run/secrets/openai)" exec elastane serve --db-dir /data --bind 0.0.0.0:9090 --health-bind 127.0.0.1:9110'
    restart: unless-stopped
    healthcheck:
      test: ["CMD", "curl", "-fsS", "http://127.0.0.1:9110/readyz"]
      interval: 10s

secrets:
  openai:
    file: /etc/elastane/openai.key
```

**Credential injection (best → acceptable).**

- **Compose / Docker secrets** (above) are the lead pattern: the secret is
  mounted at `/run/secrets/<name>` on a tmpfs, not baked into the image or
  the environment block, and the entrypoint bridges it into the env var.
- **`--env-file`** works everywhere including plain `docker run`. Keep the
  file owned by root with mode `0600`; it is plaintext on disk, so treat it
  as the convenient-but-weaker option.
- Never put secrets in a Compose `environment:` block or a `Dockerfile`
  `ENV` — both persist plaintext into config and image layers.

**Bootstrap lifecycle.** First launch with the token in the environment:

```sh
docker run -d --name elastane \
    -e ELASTANE_BOOTSTRAP_TOKEN="$(openssl rand -hex 32)" \
    ... ghcr.io/example/elastane:latest serve --db-dir /data --bind 0.0.0.0:9090
```

Mint the first admin token, then recreate the container without the
variable (a running container's environment cannot be unset in place):

```sh
docker stop elastane && docker rm elastane
docker run -d --name elastane ...   # same command, minus -e ELASTANE_BOOTSTRAP_TOKEN
```

**Rotation.** Update the secret/env file and recreate the container;
`docker stop` sends SIGTERM, so in-flight requests drain before exit.

**Health.** The `HEALTHCHECK` hits `/readyz` on the loopback health bind
(reachable in-container) so it reflects a runtime database read, not just a
TCP accept. The image must carry an HTTP client (`curl` or `wget`); add one
to minimal base images.

---

## Kubernetes

Routine credentials via `envFrom`, the bootstrap token via `secretKeyRef`,
and `httpGet` health probes:

```yaml
apiVersion: v1
kind: Secret
metadata:
  name: elastane-providers
type: Opaque
stringData:
  OPENAI_API_KEY: "sk-..."   # supply via your secret manager, not committed YAML
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: elastane
spec:
  replicas: 1
  selector:
    matchLabels: { app: elastane }
  template:
    metadata:
      labels: { app: elastane }
    spec:
      containers:
        - name: elastane
          image: ghcr.io/example/elastane:latest
          args: ["serve", "--db-dir", "/data", "--bind", "0.0.0.0:9090",
                  "--health-bind", "0.0.0.0:9110"]
          ports:
            - containerPort: 9090
            - containerPort: 9110
          envFrom:
            - secretRef:
                name: elastane-providers
          startupProbe:
            httpGet: { path: /healthz, port: 9110 }
            periodSeconds: 10
            failureThreshold: 60
          readinessProbe:
            httpGet: { path: /readyz, port: 9110 }
          livenessProbe:
            httpGet: { path: /healthz, port: 9110 }
          volumeMounts:
            - name: db
              mountPath: /data
      volumes:
        - name: db
          persistentVolumeClaim:
            claimName: elastane-db
---
apiVersion: v1
kind: Service
metadata:
  name: elastane
spec:
  selector: { app: elastane }
  ports:
    - port: 9090
      targetPort: 9090
```

**Credential injection (best → acceptable).**

- **`Secret` via `envFrom`/`secretKeyRef`** delivers keys as env vars
  directly — no file→env bridge needed. This is the lead pattern for
  routine provider keys.
- **`volumeMount` of a `Secret`** is appropriate only when you specifically
  want a file (for example to unmount it post-bootstrap); it then needs the
  file→env bridge in the container entrypoint.
- For production, drive `Secret` contents from an **ExternalSecrets**
  operator backed by Vault or a cloud KMS, so the cluster never stores the
  source-of-truth secret. The guide does not prescribe a specific operator.
- Do not commit real secret values in manifest YAML; the `stringData` above
  is illustrative.

**Bootstrap lifecycle.** Add the token via `secretKeyRef` (env delivery,
matching the path the binary reads) for the first roll:

```yaml
          env:
            - name: ELASTANE_BOOTSTRAP_TOKEN
              valueFrom:
                secretKeyRef:
                  name: elastane-bootstrap
                  key: token
```

Mint the first admin token, then drop the `env` reference, delete the
`elastane-bootstrap` Secret, and roll the Deployment:

```sh
kubectl delete secret elastane-bootstrap
kubectl rollout restart deployment/elastane
```

**Rotation.** Update the `Secret` and `kubectl rollout restart
deployment/elastane`. The rolling restart plus graceful SIGTERM drain gives
zero-dropped-request rotation.

**Health.** The `httpGet` probes target the dedicated health listener, which
binds a routable interface (`0.0.0.0:9110`) so the kubelet can reach it on
the Pod IP. `readinessProbe` `/readyz` reflects a runtime database read, so a
database that goes unhealthy pulls the Pod from rotation; `livenessProbe`
`/healthz` is process-only, restarting only a genuinely stuck process.

**Startup.** The server opens the database before it binds any listener,
including the health listener. An upgrade can rewrite stored data during that
open, once per layer. A layer with many stored commits can take minutes the
first time. The listener is not up yet, so a liveness probe would fail and the
kubelet would restart the Pod mid-pass. It would do so again on every restart.
The `startupProbe` holds the liveness and readiness probes off until the health
listener answers. It allows ten minutes here, from a period of ten seconds and
sixty failures. Raise `failureThreshold` for a database with hundreds of
thousands of commits.

Each stored change commits before the pass records that the layer is done, so
a restart resumes where the pass stopped instead of starting over. The pass
logs a summary at `INFO` when it finishes and a `WARN` naming the nodes it
could not update when it does not.

---

## launchd (macOS)

A wrapper that reads the key from the **Keychain** and execs the server is
the lead pattern — the plist itself stays free of secret material. Store
the key once:

```sh
security add-generic-password -a elastane -s elastane-openai -w 'sk-...'
```

`/usr/local/bin/elastane-launchd.sh`:

```sh
#!/bin/sh
OPENAI_API_KEY="$(security find-generic-password -a elastane -s elastane-openai -w)" \
    exec /usr/local/bin/elastane serve --db-dir /usr/local/var/elastane/db \
    --bind 127.0.0.1:9090 --health-bind 127.0.0.1:9110
```

`~/Library/LaunchAgents/com.example.elastane.plist` (or
`/Library/LaunchDaemons/` for a system service):

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
  "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.example.elastane</string>
    <key>ProgramArguments</key>
    <array>
        <string>/usr/local/bin/elastane-launchd.sh</string>
    </array>
    <key>KeepAlive</key>
    <true/>
    <key>StandardErrorPath</key>
    <string>/usr/local/var/log/elastane.log</string>
</dict>
</plist>
```

```sh
launchctl load ~/Library/LaunchAgents/com.example.elastane.plist
```

**Credential injection.** Lead with the Keychain wrapper above — the
secret-handling principle explicitly endorses OS-native stores. Plaintext
`EnvironmentVariables` in the plist is an **anti-pattern**: the plist is a
plaintext file on disk, so embedding the key there violates that principle.

**Bootstrap lifecycle.** Add the bootstrap token to the wrapper (or a
one-shot Keychain item) for the first run, mint the admin token, then remove
it and reload:

```sh
launchctl kickstart -k gui/$(id -u)/com.example.elastane
```

**Rotation.** Update the Keychain item and
`launchctl kickstart -k gui/$(id -u)/com.example.elastane`; the graceful
handler drains in-flight requests.

**Health.** `KeepAlive` restarts the service on crash. launchd has no
built-in readiness gate, but a monitoring script can now
`curl -fsS http://127.0.0.1:9110/readyz` for readiness (runtime database
read) or `/healthz` for liveness.

---

## Troubleshooting

- **Port already in use.** Startup fails loudly with `failed to bind
  <addr>`. Pick a free port via `--bind`, or stop the conflicting process.
- **Credential not found at startup.** A missing provider key surfaces as a
  startup error rather than a silent fallback.
  Confirm the variable is actually in the process environment — for
  file-delivered secrets, verify the file→env bridge ran (a common mistake
  is pointing the binary at the file path directly).
- **Proxy strips `Authorization`.** Both the data plane and the admin plane
  expect bearer tokens; ensure the reverse proxy forwards the
  `Authorization` header (see
  [server-setup.md "Set up TLS termination"](server-setup.md#step-4-set-up-tls-termination)).
- **TLS misconfiguration.** `elastane serve` speaks plain HTTP; TLS lives at
  the proxy. If clients see protocol errors, confirm the proxy terminates
  TLS and forwards to the plain-HTTP bind address.
- **Bootstrap returns `401` / hatch won't open.** The hatch needs zero
  active tokens. If any token already exists (even a revoked-but-not-purged
  or non-admin one), the hatch stays closed — use an existing admin token
  instead, or see
  [admin-api.md](../architecture/admin-api.md#the-bootstrap-escape-hatch).
- **Metrics endpoint exposed.** `--metrics-bind` has no auth. If `/metrics`
  is reachable from untrusted networks, rebind it to localhost or a private
  interface.
