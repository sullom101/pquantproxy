package metrics

import (
	"crypto/fips140"
	"runtime"
)

// Set is every pqproxy metric. Documented in
// site/content/docs/reference/metrics.md.
type Set struct {
	Registry *Registry

	Decisions          *Counter
	DecisionSeconds    *Histogram
	ClientDecisions    *Counter
	Countersign        *Counter
	SignSeconds        *Histogram
	TLSHandshakes      *Counter
	KeysetAge          *Gauge
	KeysetFetch        *Counter
	NativeJWKSFetch    *Counter
	UpstreamUp         *Gauge
	UpstreamErrors     *Counter
	ConfigReloads      *Counter
	PolicyMode         *Gauge
	BuildInfo          *Gauge
	DecisionLogDropped *Counter
}

// NewSet registers every pqproxy metric on r.
func NewSet(r *Registry) *Set {
	return &Set{
		Registry:           r,
		Decisions:          r.NewCounter("pqproxy_decisions_total", "Guard decisions on logins and API calls.", []string{"route", "idp", "protocol", "decision", "reason", "verified_by"}),
		DecisionSeconds:    r.NewHistogram("pqproxy_decision_seconds", "Time to reach a guard decision.", []string{"front"}),
		ClientDecisions:    r.NewCounter("pqproxy_client_decisions_total", "Guard decisions per OAuth client or SAML service provider.", []string{"idp", "client_id", "decision"}, MaxSeries(200)),
		Countersign:        r.NewCounter("pqproxy_countersign_total", "Countersignatures added by edge and egress routes.", []string{"route", "kind", "result"}),
		SignSeconds:        r.NewHistogram("pqproxy_sign_seconds", "Time to make one signature.", []string{"backend"}),
		TLSHandshakes:      r.NewCounter("pqproxy_tls_handshakes_total", "Completed TLS handshakes by key exchange group.", []string{"listener", "group", "pq"}),
		KeysetAge:          r.NewGauge("pqproxy_keyset_age_seconds", "Age of the key set in use for each IdP.", []string{"idp"}),
		KeysetFetch:        r.NewCounter("pqproxy_keyset_fetch_total", "Key set downloads by result.", []string{"idp", "result"}),
		NativeJWKSFetch:    r.NewCounter("pqproxy_native_jwks_fetch_total", "JWKS downloads for native ML-DSA tokens by result.", []string{"idp", "result"}),
		UpstreamUp:         r.NewGauge("pqproxy_upstream_up", "1 when an upstream target passes health checks.", []string{"route", "upstream"}),
		UpstreamErrors:     r.NewCounter("pqproxy_upstream_errors_total", "Requests that no upstream target could answer.", []string{"route"}),
		ConfigReloads:      r.NewCounter("pqproxy_config_reloads_total", "Configuration reloads by result.", []string{"result"}),
		PolicyMode:         r.NewGauge("pqproxy_policy_mode", "1 for the mode each policy rule is in.", []string{"rule", "mode"}),
		BuildInfo:          r.NewGauge("pqproxy_build_info", "Always 1; labels describe the build.", []string{"version", "commit", "go", "fips"}),
		DecisionLogDropped: r.NewCounter("pqproxy_decision_log_dropped_total", "Decision log lines dropped because the writer could not keep up or the write failed (for example, a full disk).", []string{"outcome"}),
	}
}

// SetBuildInfo records the build labels.
func (s *Set) SetBuildInfo(version, commit string) {
	fips := "false"
	if fips140.Enabled() {
		fips = "true"
	}
	s.BuildInfo.Set(1, version, commit, runtime.Version(), fips)
}

// Default is the process-wide set used by the runtime.
var Default = NewSet(NewRegistry())
