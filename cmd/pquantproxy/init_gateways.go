package main

import (
	"bytes"
	"fmt"
	"text/template"

	"github.com/sullom101/pquantproxy/internal/countersign"
	"github.com/sullom101/pquantproxy/internal/keys"
)

// gatewayData fills the gateway snippets.
type gatewayData struct {
	Host         string // app host name
	Example      bool   // Host is a placeholder: init guard got no -app-host
	GRPC, HTTP   string // pquantproxy authz listeners
	GRPCPort     string
	HeaderBuffer int // NGINX large_client_header_buffers size, in KiB
	// FailOpen is what the gateway does when no guard answers. It is true
	// while the guard only monitors: a gateway that blocked then would turn
	// a guard outage into a login outage and stop no forged login.
	FailOpen bool
}

// FailNote is the comment beside the failure switch in a snippet.
func (d gatewayData) FailNote() string {
	if d.FailOpen {
		return "set to false before you enforce"
	}
	return "this guard enforces: keep false"
}

// failStep is the next step about the gateway's failure switch. name is
// what the gateway calls it and where.
func (d gatewayData) failStep(name string) string {
	if d.FailOpen {
		return fmt.Sprintf("%s is true: while the guard only monitors, requests pass if no guard answers, so a guard outage cannot stop logins. Set it to false before you enforce anything; if it stays true, unsigned logins pass whenever the guards are down. pquantproxy check says which value your config needs.", name)
	}
	return fmt.Sprintf("Keep %s false: this guard enforces, so the gateway must refuse requests when no guard answers.", name)
}

type genFile struct{ name, what, body string }

// headerNeed is the header size a countersignature of a needs.
func headerNeed(a keys.Algorithm) int { return countersign.HeaderBudget(a) }

// nginxBuffer returns a header buffer size in KiB (a power of two) with a
// quarter of headroom over the largest header the algorithms need.
func nginxBuffer(algs []keys.Algorithm) int {
	need := headerNeed(keys.MLDSA65)
	for _, a := range algs {
		need = max(need, headerNeed(a))
	}
	kb := 8
	for kb*1024 < need*5/4 {
		kb *= 2
	}
	return kb
}

func render(name, src string, d gatewayData) string {
	var b bytes.Buffer
	if err := template.Must(template.New(name).Parse(src)).Execute(&b, d); err != nil {
		panic(fmt.Sprintf("gateway template %s: %v", name, err)) // fixed templates: a failure is a bug
	}
	return b.String()
}

// gatewayFiles returns the snippets for a gateway and the next steps that
// go with them.
func gatewayFiles(gateway string, d gatewayData) ([]genFile, []string) {
	switch gateway {
	case "envoy":
		return []genFile{{"envoy-ext-authz.yaml", "the Envoy filter and cluster to merge into your Envoy config", render(gateway, envoyTmpl, d)}},
			[]string{"Merge envoy-ext-authz.yaml into your Envoy config: the pquantproxy cluster under static_resources.clusters, and the ext_authz filter before the router filter of " + d.listener() + ".", d.failStep("failure_mode_allow in envoy-ext-authz.yaml")}
	case "istio":
		return []genFile{
				{"istio-meshconfig.yaml", "the extension provider to add to the Istio mesh config", render(gateway, istioMeshTmpl, d)},
				{"istio-authorizationpolicy.yaml", "the policy that sends requests for the app to pquantproxy", render(gateway, istioPolicyTmpl, d)},
			},
			[]string{"Run pquantproxy in the cluster (the Helm chart, or a Deployment and a Service named pquantproxy in namespace pquantproxy on port 9191).", "Add the extension provider from istio-meshconfig.yaml to your mesh config (istioctl install -f, or the istio ConfigMap).", "Edit the selector in istio-authorizationpolicy.yaml to match your app's pods, then: kubectl apply -f istio-authorizationpolicy.yaml", d.failStep("failOpen in istio-meshconfig.yaml")}
	case "envoy-gateway":
		return []genFile{{"envoy-gateway-securitypolicy.yaml", "the SecurityPolicy that sends requests for the app to pquantproxy", render(gateway, envoyGatewayTmpl, d)}},
			[]string{"Run pquantproxy in the cluster (the Helm chart, or a Deployment and a Service named pquantproxy on port 9191) in the namespace of your HTTPRoute.", "Edit targetRefs in envoy-gateway-securitypolicy.yaml to name your HTTPRoute, then: kubectl apply -f envoy-gateway-securitypolicy.yaml", d.failStep("extAuth.failOpen in envoy-gateway-securitypolicy.yaml")}
	case "nginx":
		return []genFile{{"nginx-pquantproxy.conf", "the NGINX map, header buffer size and location blocks", render(gateway, nginxTmpl, d)}},
			[]string{fmt.Sprintf("Merge nginx-pquantproxy.conf into the server block for %s. The header buffers (%dk) fit the largest post-quantum token; NGINX's default of 8k does not.", d.Host, d.HeaderBuffer), "Reload NGINX: nginx -t && nginx -s reload", "NGINX's auth_request sends no request body, so SAML and WS-Federation forms are not checked through it. If the app takes SAML logins, put a guard with -gateway none on its ACS path."}
	case "traefik":
		return []genFile{{"traefik-pquantproxy.yaml", "the Traefik middlewares (dynamic configuration)", render(gateway, traefikTmpl, d)}},
			[]string{"Add traefik-pquantproxy.yaml to Traefik's dynamic configuration (file provider), and list the middlewares pquantproxy, strip-countersig on the router for " + d.Host + ", in that order.", "Traefik's forwardAuth sends no request body, so SAML and WS-Federation forms are not checked through it. If the app takes SAML logins, put a guard with -gateway none on its ACS path."}
	case "caddy":
		return []genFile{{"Caddyfile.pquantproxy", "the Caddy site block", render(gateway, caddyTmpl, d)}},
			[]string{"Merge Caddyfile.pquantproxy into your Caddyfile (replace app:8000 with the app's address), then: caddy reload", "Caddy's forward_auth sends no request body, so SAML and WS-Federation forms are not checked through it. If the app takes SAML logins, put a guard with -gateway none on its ACS path."}
	}
	return nil, nil
}

const envoyTmpl = `# pquantproxy for Envoy (ext_authz v3). Generated by pquantproxy init guard.
# Merge into your Envoy config. Guide: https://github.com/sullom101/pquantproxy/blob/main/site/content/docs/gateways/envoy.md

static_resources:
  clusters:
    - name: pquantproxy
      type: STRICT_DNS
      connect_timeout: 1s
      typed_extension_protocol_options:
        envoy.extensions.upstreams.http.v3.HttpProtocolOptions:
          "@type": type.googleapis.com/envoy.extensions.upstreams.http.v3.HttpProtocolOptions
          explicit_http_config: {http2_protocol_options: {}}
      load_assignment:
        cluster_name: pquantproxy
        endpoints:
          - lb_endpoints:
              - endpoint: {address: {socket_address: {address: 127.0.0.1, port_value: {{.GRPCPort}}}}}

# In the HTTP connection manager of the listener for {{.Host}}, before the
# router filter. Envoy's default header limit (max_request_headers_kb: 60)
# is large enough for post-quantum tokens.
http_filters:
  - name: envoy.filters.http.ext_authz
    typed_config:
      "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz
      transport_api_version: V3
      grpc_service:
        envoy_grpc: {cluster_name: pquantproxy}
        timeout: 0.5s
      failure_mode_allow: {{.FailOpen}}     # {{.FailNote}}
      with_request_body:            # needed to check SAML and WS-Federation forms
        max_request_bytes: 65536
        allow_partial_message: false
        pack_as_bytes: true
  - name: envoy.filters.http.router
    typed_config:
      "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
`

const istioMeshTmpl = `# pquantproxy as an Istio ext_authz provider. Generated by pquantproxy init guard.
# Guide: https://github.com/sullom101/pquantproxy/blob/main/site/content/docs/gateways/istio.md
# Add to the mesh config (IstioOperator spec.meshConfig, or the istio ConfigMap).
meshConfig:
  extensionProviders:
    - name: pquantproxy
      envoyExtAuthzGrpc:
        service: pquantproxy.pquantproxy.svc.cluster.local
        port: {{.GRPCPort}}
        timeout: 0.5s
        failOpen: {{.FailOpen}}             # {{.FailNote}}
        includeRequestBodyInCheck:   # needed to check SAML and WS-Federation forms
          maxRequestBytes: 65536
          allowPartialMessage: false
          packAsBytes: true
`

const istioPolicyTmpl = `# Sends requests for {{.Host}} to pquantproxy. Generated by pquantproxy init guard.
apiVersion: security.istio.io/v1
kind: AuthorizationPolicy
metadata:
  name: pquantproxy
  namespace: default        # the app's namespace
spec:
  selector:
    matchLabels:
      app: my-app           # the app's pod labels
  action: CUSTOM
  provider:
    name: pquantproxy
  rules:
    - to:
        - operation:
            hosts: ["{{.Host}}"]
`

const envoyGatewayTmpl = `# Sends requests on an HTTPRoute to pquantproxy. Generated by pquantproxy init guard.
# Guide: https://github.com/sullom101/pquantproxy/blob/main/site/content/docs/gateways/envoy-gateway.md
apiVersion: gateway.envoyproxy.io/v1alpha1
kind: SecurityPolicy
metadata:
  name: pquantproxy
spec:
  targetRefs:
    - group: gateway.networking.k8s.io
      kind: HTTPRoute
      name: my-route        # the HTTPRoute for {{.Host}}
  extAuth:
    failOpen: {{.FailOpen}}          # {{.FailNote}}
    bodyToExtAuth:          # needed to check SAML and WS-Federation forms
      maxRequestBytes: 65536
    grpc:
      backendRefs:
        - name: pquantproxy
          port: {{.GRPCPort}}
`

const nginxTmpl = `# pquantproxy for NGINX (auth_request). Generated by pquantproxy init guard.
# Guide: https://github.com/sullom101/pquantproxy/blob/main/site/content/docs/gateways/nginx.md

# In the http block:
map $pq_auth $pq_auth_or_original { "" $http_authorization; default $pq_auth; }

# In the server block for {{.Host}}:
# Post-quantum tokens make large headers; NGINX's default buffers (8k) are too small.
large_client_header_buffers 4 {{.HeaderBuffer}}k;

location = /_pquantproxy {
    internal;
    proxy_pass http://{{.HTTP}}/authz;
    proxy_pass_request_body off;
    proxy_set_header Content-Length "";
    proxy_set_header X-Original-Method $request_method;
    proxy_set_header X-Original-URI $request_uri;
    proxy_set_header X-Original-Host $host;
    proxy_buffer_size {{.HeaderBuffer}}k;   # pquantproxy answers with the unwrapped token
    proxy_buffers 8 {{.HeaderBuffer}}k;     # NGINX refuses to start if these are smaller than proxy_buffer_size
}

location / {
    auth_request /_pquantproxy;
    auth_request_set $pq_auth $upstream_http_x_pq_authorization;
    auth_request_set $pq_kid  $upstream_http_pq_verified_kid;
    auth_request_set $pq_by   $upstream_http_pq_verified_by;
    auth_request_set $pq_idp  $upstream_http_pq_idp;
    auth_request_set $pq_mon  $upstream_http_pq_monitor_reason;
    proxy_set_header Authorization     $pq_auth_or_original;
    proxy_set_header PQ-Countersig     "";
    proxy_set_header PQ-Verified-KID   $pq_kid;
    proxy_set_header PQ-Verified-By    $pq_by;
    proxy_set_header PQ-IdP            $pq_idp;
    proxy_set_header PQ-Monitor-Reason $pq_mon;
    proxy_pass http://app;  # your app
}
`

const traefikTmpl = `# pquantproxy for Traefik (forwardAuth). Generated by pquantproxy init guard.
# Guide: https://github.com/sullom101/pquantproxy/blob/main/site/content/docs/gateways/traefik.md
# Dynamic configuration. On the router for {{.Host}}:
#   middlewares: [pquantproxy, strip-countersig]   (pquantproxy first: it needs PQ-Countersig)
http:
  middlewares:
    pquantproxy:
      forwardAuth:
        address: http://{{.HTTP}}/authz
        authResponseHeaders: [Authorization, PQ-Verified-KID, PQ-Verified-By, PQ-IdP, PQ-Monitor-Reason]
    strip-countersig:
      headers:
        customRequestHeaders:
          PQ-Countersig: ""
`

const caddyTmpl = `# pquantproxy for Caddy (forward_auth). Generated by pquantproxy init guard.
# Guide: https://github.com/sullom101/pquantproxy/blob/main/site/content/docs/gateways/caddy.md
{{.Host}} {
    forward_auth {{.HTTP}} {
        uri /authz
        copy_headers Authorization PQ-Verified-KID PQ-Verified-By PQ-IdP PQ-Monitor-Reason
    }
    request_header -PQ-Countersig
    reverse_proxy app:8000   # your app
}
`

// listener names the Envoy listener to change: the app's host when
// init guard was given one, else a description.
func (d gatewayData) listener() string {
	if d.Example {
		return "your app's listener"
	}
	return "the listener for " + d.Host
}
