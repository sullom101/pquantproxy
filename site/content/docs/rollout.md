---
title: "Rollout"
weight: 5
---

A safe rollout never blocks a login you didn't expect to block. pquantproxy is
built for that order: look first, then watch, then enforce one IdP or
route at a time, and keep the evidence.

```mermaid
flowchart LR
  scan["Day 0<br/>pquantproxy scan"] --> mon["Deploy in monitor<br/>pquantproxy init"]
  mon --> cov["Watch coverage<br/>pquantproxy coverage"]
  cov --> fix["Fix the clients<br/>that pass unsigned"]
  fix --> cov
  cov --> enf["Enforce per IdP or route<br/>pquantproxy enforce"]
  enf --> rep["Evidence<br/>pquantproxy report"]
  enf -. "rollback" .-> back["pquantproxy monitor"]
```

## Who does what

Two teams usually share a rollout. Neither changes its IdP or app code.

```mermaid
flowchart TB
  subgraph idt["Identity team: owns the IdPs"]
    direction LR
    e1["pquantproxy init edge<br/>point it at the IdP"] --> e2["Send logins through the edge<br/>IdP config unchanged"] --> e3["Share pq-edge/trust-bundle<br/>public keys only"]
  end
  subgraph bet["Backend team: owns the apps and APIs"]
    direction LR
    g1["pquantproxy init guard -trust ...<br/>name your gateway"] --> g2["Paste the gateway snippet<br/>app code unchanged"] --> g3["Guards start in monitor<br/>nothing is blocked yet"]
  end
  subgraph both["Both teams, one route at a time"]
    direction LR
    c["pquantproxy coverage<br/>unsigned traffic left"] --> f["pquantproxy enforce<br/>refuses if unsafe"] --> r["pquantproxy report<br/>evidence for auditors"]
  end
  idt -. "trust bundle" .-> bet
  bet --> both
```

- **Identity team.** Runs `pquantproxy init edge` next to each IdP and
  sends logins through the edge. The IdP keeps its own config and keys.
  It hands the `trust-bundle` folder to the backend team. The folder holds
  public keys only, so it is safe to send by any normal channel.
- **Backend team.** Runs `pquantproxy init guard` with that folder and
  pastes the snippet it writes into the gateway (or uses `-gateway none`
  to put the guard in front of the app). Guards start in monitor.
- **Together.** Watch `pquantproxy coverage`, then `pquantproxy enforce`
  one route or IdP at a time. Whoever answers auditors runs
  `pquantproxy report`; see [where to run it](/docs/evidence/report/#where-to-run-it).

## Day 0: scan

See what is classical today. `pquantproxy scan` is read-only and never sends
credentials.

```bash
pquantproxy scan -issuer https://login.example.com/realms/corp \
  -endpoint https://api.example.com -cbom crypto.cdx.json
```

It reports how your IdP signs tokens, which TLS key exchange each endpoint
accepts, and a "What a pquantproxy rollout here needs" list. Add
`-probe-headers` to find each endpoint's request header limit (this sends
a few test requests). Countersignatures need headers of about 8 KB; the
scan tells you which proxies to raise. See [Scan](/docs/scan/).

## Step 1: deploy in monitor

Set up an edge next to each IdP, and guards in front of your APIs. Guards
start in **monitor** by default: nothing is blocked, every decision is
logged.

```bash
pquantproxy init edge -dir pq-edge -idp-url http://127.0.0.1:8080 -idp-name corp \
  -issuer https://login.example.com/realms/corp
pquantproxy init guard -dir pq-guard -gateway envoy -trust pq-edge/trust-bundle \
  -admin 10.0.0.11:9090   # this guard host's private address
pquantproxy check -config pq-guard/pquantproxy.yaml
```

`-issuer` is the `iss` value in the IdP's tokens as clients see them
through the edge (for a SAML-only IdP, pass `-saml-entity-id` with its
`<Issuer>` instead; pass both if it does both). Guards use it to tell that
a token **without** a countersignature claims to come from `corp`. Without
it, such a token counts as IdP `unknown`, and a rule that enforces `corp`
never blocks a forged one. `init edge` refuses to run without one of them.
With only `-issuer`, it uses the same value for SAML, which is right for
Keycloak; Entra ID and Okta use a different SAML `<Issuer>`, so pass
`-saml-entity-id` for them. The edge logs a warning when it countersigns a
login whose issuer it does not list: fix that before you enforce, or a
forged copy of that login will not be blocked.

`-admin` is where the guard answers `coverage` and `enforce`. The default,
`127.0.0.1:9090`, can only be reached from the guard's own machine; to run
those commands from elsewhere, use a private address they can reach (never
a public one), or run them on each guard host.

`init edge` writes a `trust-bundle/` folder to copy to the guards. `init
guard` writes the gateway snippet next to the config, puts the starting
mode in `policy.default` (so per-IdP rules decide), and sends decisions to
`decisions.jsonl` next to the config (`-decision-log` changes it). Trying
it on one machine? The edge and the guard both default to `-listen :8443`
and `-admin 127.0.0.1:9090`, so give the guard others, for example
`-listen :9443 -admin 127.0.0.1:9091`, and pass
`-admin http://127.0.0.1:9091` to `coverage` and `enforce`. Fix every item
`pquantproxy check` lists before you go on. Run at least two guards (the Helm
chart runs three). Gateway-specific steps: [Gateways](/docs/gateways/);
IdP-specific steps: [IdPs](/docs/idps/).

## Step 2: watch coverage

Send real traffic through for a while (a full business cycle, including
nightly and monthly jobs, is a good minimum). Then:

```bash
pquantproxy coverage -admin http://10.0.0.11:9090,http://10.0.0.12:9090
```

```text
IDP   ROUTE    PROTOCOL  CHECKED  PQ-SIGNED  MONITOR PASSES  DENIED  COVERAGE  READY TO ENFORCE?
corp  billing  oidc      143      140        3               0       97.9%     no: 3 requests had no valid post-quantum signature
corp  portal   saml      110      110        0               0       100.0%    yes

Clients still sending requests without a valid post-quantum signature:
  corp / billing: nightly-batch (3)
```

A route is **ready to enforce** when it had no monitor passes in the window
(default 24h, `-window 1h|24h|since_start`) and at least 100 checked
requests (`-min`).

## Step 3: fix what passes unsigned

Each monitor pass is a client that would be blocked. Common causes:

| What you see | Usual cause | Fix |
| --- | --- | --- |
| A client logs in without going through the edge | It calls the IdP directly | Point it at the edge's address instead of the IdP's |
| A batch or SCIM job | Long-lived token, no edge in the path | Put an egress beside it: `pquantproxy init egress -dir pq-out -target https://api.example.com` |
| A whole IdP is unsigned | Its edge is missing or its token paths differ | Check the edge's `token_paths` on the [IdP page](/docs/idps/) |
| Reason `unknown_kid` | The guard doesn't have the edge's current key | Check the key set URL and pinned roots; see [rotation](/docs/keys/rotation/) |

If you need to enforce an IdP while one known client catches up, add a
narrow monitor rule above it:

```yaml
policy:
  rules:
    - name: batch-exception
      match: { idp: corp, client_id: nightly-batch }
      mode: monitor
```

## Step 4: enforce, one IdP or route at a time

```bash
pquantproxy enforce -config pq-guard/pquantproxy.yaml -idp corp \
  -admin http://10.0.0.11:9090,http://10.0.0.12:9090
```

`pquantproxy enforce` edits the config in place (comments and layout are kept)
and refuses, without changing anything, when:

- a guard's `/coverage` can't be read, or no admin address is known;
- the guards checked no requests for the target in the last 24 hours;
- any request for the target passed only because of monitor mode in the
  last 24 hours;
- fewer than 2 guard copies run (from `-replicas`, `guard.replicas` in
  `-helm-values`, or how many guards answered);
- a guard started less than 24 hours ago. Guards keep coverage in memory,
  so a restart forgets what came before; wait, or read the decision logs
  with `pquantproxy report -logs FILES -since 24h` before using `-force`.

It also refuses when the change would not block a forged login:

- the IdP lists no `issuers` or `saml_entity_ids`, so its unsigned tokens
  count as IdP `unknown` and the rule never matches them;
- a route sets its own `mode`, which is checked before policy rules;
- for `-idp`, requests on the same routes had tokens that matched no IdP
  (IdP `unknown`) and passed in monitor mode.

`pquantproxy check` and the evidence report flag the first two as well.

Use `-force` only if you accept that risk. You can target `-route NAME`,
`-idp NAME` (changes or adds a rule `idp-<name>`) or `-rule NAME`. If an
earlier rule still wins for some requests, the command prints a note.

The command prints how to apply the change. A running pquantproxy re-reads the
file within `reload_interval` (default 30s); to apply it at once:

```bash
kill -HUP $(pgrep -x pquantproxy)
# On Kubernetes:
helm upgrade pquantproxy charts/pquantproxy -n pquantproxy --reuse-values --set-file config=pq-guard/pquantproxy.yaml
```

When any rule enforces, the gateway must fail closed when no guard answers.
The Envoy, Istio and Envoy Gateway configs from `pquantproxy init guard`
fail open, so that a guard outage cannot stop logins while you only
monitor. Before your first enforce, set `failure_mode_allow: false` (Istio
and Envoy Gateway: `failOpen: false`) and reload the gateway; otherwise
unsigned logins pass whenever the guards are down. `pquantproxy enforce`
prints this when its change is the first that enforces, `pquantproxy check`
tells you which value your config needs, and the Helm chart sets it with
`failureModeAllow: auto`. NGINX, Traefik and Caddy have no such switch:
they refuse requests when the guard does not answer.

## Step 5: report

```bash
pquantproxy report -logs 'pq-guard/decisions.jsonl*' -config pq-guard/pquantproxy.yaml -out report.html
```

`-logs` takes every guard's decision log. The configs in `deploy/` and the
Helm chart (with `decisionLog.persistence`) write to
`/var/log/pquantproxy/decisions.jsonl`, so there use
`-logs '/var/log/pquantproxy/*.jsonl*'`.

The report covers the last 30 days by default (`-since`): coverage per IdP,
when each rule started enforcing, remaining classical paths with the fix,
the cryptography inventory and the questionnaire mapping. See
[report](/docs/evidence/report/).

## Rollback

`pquantproxy monitor` always works. It needs no coverage data and no replicas:

```bash
pquantproxy monitor -config pq-guard/pquantproxy.yaml -idp corp
kill -HUP $(pgrep -x pquantproxy)
```

With the Helm chart's values instead of a config file, drop every rule
(the chart's default mode is monitor):

```bash
helm upgrade pquantproxy charts/pquantproxy -n pquantproxy --reuse-values \
  --set policy.default.mode=monitor --set policy.rules=null
```

From then on, requests without a valid post-quantum signature pass and are
logged as `monitor_pass`. Every mode change is written to the decision log
as a `policy_change` line, so the report shows the rollback too.

**If every guard is down** in enforce mode, the gateway blocks requests.
Break-glass: switch the affected rules to monitor with the command above
and redeploy. See [failures and restarts](/docs/operations/failures-and-restarts/).

## Checklist

- [ ] `pquantproxy scan` run against each IdP and API; header limits raised to at least 8 KB (16k for NGINX)
- [ ] One edge next to each IdP, on the same host or pod
- [ ] Signing keys in KMS or Vault for production, not local files ([keys](/docs/keys/))
- [ ] Every IdP in each guard's registry, each with its own issuers
- [ ] At least 2 guards running; `pquantproxy check` shows no problems
- [ ] Decision log written to a file on a persistent volume, not stdout
- [ ] Apps reachable only through the gateway and guard (network policy)
- [ ] Coverage watched for a full business cycle; every monitor pass explained
- [ ] Gateway set to fail closed once any rule enforces
- [ ] Alerts on denies, key set age and dropped log lines ([metrics and alerts](/docs/operations/metrics-and-alerts/))
- [ ] Enforced one IdP or route at a time with `pquantproxy enforce`
- [ ] Rollback command written down for the on-call team
- [ ] First `pquantproxy report` generated and stored
