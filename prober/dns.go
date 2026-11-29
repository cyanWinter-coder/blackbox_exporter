// Copyright 2016 The Prometheus Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package prober

import (
	"context"
	"log/slog"
	"net"
	"regexp"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
	"github.com/prometheus/client_golang/prometheus"
	pconfig "github.com/prometheus/common/config"

	"github.com/prometheus/blackbox_exporter/config"
)

// dnsProbePhase names the recoverable states the DNS probe moves through.
// Transitions only ever go forward: resolve -> query -> classify -> commit.
// A failure in any phase aborts the transition and leaves the previously
// committed snapshot untouched.
type dnsProbePhase string

const (
	dnsPhaseResolve  dnsProbePhase = "resolve"
	dnsPhaseQuery    dnsProbePhase = "query"
	dnsPhaseClassify dnsProbePhase = "classify"
)

// dnsProbeSnapshot is the private, uncommitted working state of one probe
// attempt. Nothing in here is visible outside ProbeDNS until it is handed to
// dnsProbeCommitter.commit, which is the single publication point.
type dnsProbeSnapshot struct {
	phase dnsProbePhase

	// Timing observations, staged locally and published together.
	lookupSeconds  float64
	connectSeconds float64
	requestSeconds float64

	// Raw response observations. A truncated response keeps whatever partial
	// counts the server returned so operators can still see why the probe failed.
	answerRRS     float64
	authorityRRS  float64
	additionalRRS float64
	queryOK       bool

	// Present only for SOA queries, mirroring the historical behaviour.
	soaSerial    float64
	hasSOASerial bool
}

// dnsQueryResult is what a query attempt reports back. It is an uncommitted
// result: the runner goroutine may only stage it, never publish it.
type dnsQueryResult struct {
	response *dns.Msg
	rtt      time.Duration
	err      error
}

// dnsProbeCommitter owns publication of a probe attempt. At most one Commit
// call ever wins the compare-and-swap and becomes visible on the registry;
// losing calls (retries, late tasks racing termination) are discarded and the
// previously committed snapshot is retained. Cleanup is idempotent so that any
// termination path can invoke it safely.
type dnsProbeCommitter struct {
	registry *prometheus.Registry
	logger   *slog.Logger

	// Metrics are constructed up front but only registered at commit time, so
	// an uncommitted attempt can never be observed through the registry.
	durationGaugeVec   *prometheus.GaugeVec
	answerRRSGauge     prometheus.Gauge
	authorityRRSGauge  prometheus.Gauge
	additionalRRSGauge prometheus.Gauge
	querySucceeded     prometheus.Gauge
	soaGauge           prometheus.Gauge

	committed atomic.Bool

	cleanupOnce sync.Once
	cleanupFn   func()
}

func newDNSProbeCommitter(registry *prometheus.Registry, logger *slog.Logger) *dnsProbeCommitter {
	c := &dnsProbeCommitter{
		registry: registry,
		logger:   logger,
		durationGaugeVec: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "probe_dns_duration_seconds",
			Help: "Duration of DNS request by phase",
		}, []string{"phase"}),
		answerRRSGauge: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "probe_dns_answer_rrs",
			Help: "Returns number of entries in the answer resource record list",
		}),
		authorityRRSGauge: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "probe_dns_authority_rrs",
			Help: "Returns number of entries in the authority resource record list",
		}),
		additionalRRSGauge: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "probe_dns_additional_rrs",
			Help: "Returns number of entries in the additional resource record list",
		}),
		querySucceeded: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "probe_dns_query_succeeded",
			Help: "Displays whether or not the query was executed successfully",
		}),
	}
	for _, lv := range []string{"resolve", "connect", "request"} {
		c.durationGaugeVec.WithLabelValues(lv)
	}
	return c
}

// registerCleanup records the idempotent cleanup path for temporary
// resources. The stored function runs at most once no matter how often
// cleanup is invoked.
func (c *dnsProbeCommitter) registerCleanup(fn func()) {
	c.cleanupFn = fn
}

// cleanup runs the registered teardown exactly once, no matter how many
// termination paths (normal return, abort, late task) reach it.
func (c *dnsProbeCommitter) cleanup() {
	c.cleanupOnce.Do(func() {
		if c.cleanupFn != nil {
			c.cleanupFn()
		}
	})
}

// commit is the only publication point. The compare-and-swap guarantees that
// concurrent or retried attempts cannot overwrite one another: the first
// committed snapshot wins and every later attempt is rejected while the
// existing snapshot stays visible.
func (c *dnsProbeCommitter) commit(snap *dnsProbeSnapshot, success bool) bool {
	if !c.committed.CompareAndSwap(false, true) {
		c.logger.Error("Discarding late probe result, a result was already committed", "phase", snap.phase)
		return false
	}

	c.registry.MustRegister(c.durationGaugeVec)
	c.registry.MustRegister(c.answerRRSGauge)
	c.registry.MustRegister(c.authorityRRSGauge)
	c.registry.MustRegister(c.additionalRRSGauge)
	c.registry.MustRegister(c.querySucceeded)

	c.durationGaugeVec.WithLabelValues("resolve").Set(snap.lookupSeconds)
	c.durationGaugeVec.WithLabelValues("connect").Set(snap.connectSeconds)
	c.durationGaugeVec.WithLabelValues("request").Set(snap.requestSeconds)
	c.answerRRSGauge.Set(snap.answerRRS)
	c.authorityRRSGauge.Set(snap.authorityRRS)
	c.additionalRRSGauge.Set(snap.additionalRRS)
	if snap.queryOK {
		c.querySucceeded.Set(1)
	}
	if snap.hasSOASerial {
		c.soaGauge = prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "probe_dns_serial",
			Help: "Returns the serial number of the zone",
		})
		c.registry.MustRegister(c.soaGauge)
		c.soaGauge.Set(snap.soaSerial)
	}
	return true
}

// validRRs checks a slice of RRs received from the server against a DNSRRValidator.
func validRRs(rrs *[]dns.RR, v *config.DNSRRValidator, logger *slog.Logger) bool {
	anyMatch := false
	allMatch := true
	// Fail the probe if there are no RRs of a given type, but a regexp match is required
	// (i.e. FailIfNotMatchesRegexp or FailIfNoneMatchesRegexp is set).
	if len(*rrs) == 0 && len(v.FailIfNotMatchesRegexp) > 0 {
		logger.Error("fail_if_not_matches_regexp specified but no RRs returned")
		return false
	}
	if len(*rrs) == 0 && len(v.FailIfNoneMatchesRegexp) > 0 {
		logger.Error("fail_if_none_matches_regexp specified but no RRs returned")
		return false
	}
	for _, rr := range *rrs {
		logger.Debug("Validating RR", "rr", rr)
		for _, re := range v.FailIfMatchesRegexp {
			match, err := regexp.MatchString(re, rr.String())
			if err != nil {
				logger.Error("Error matching regexp", "regexp", re, "err", err)
				return false
			}
			if match {
				logger.Error("At least one RR matched regexp", "regexp", re, "rr", rr)
				return false
			}
		}
		for _, re := range v.FailIfAllMatchRegexp {
			match, err := regexp.MatchString(re, rr.String())
			if err != nil {
				logger.Error("Error matching regexp", "regexp", re, "err", err)
				return false
			}
			if !match {
				allMatch = false
			}
		}
		for _, re := range v.FailIfNotMatchesRegexp {
			match, err := regexp.MatchString(re, rr.String())
			if err != nil {
				logger.Error("Error matching regexp", "regexp", re, "err", err)
				return false
			}
			if !match {
				logger.Error("At least one RR did not match regexp", "regexp", re, "rr", rr)
				return false
			}
		}
		for _, re := range v.FailIfNoneMatchesRegexp {
			match, err := regexp.MatchString(re, rr.String())
			if err != nil {
				logger.Error("Error matching regexp", "regexp", re, "err", err)
				return false
			}
			if match {
				anyMatch = true
			}
		}
	}
	if len(v.FailIfAllMatchRegexp) > 0 && !allMatch {
		logger.Error("Not all RRs matched regexp")
		return false
	}
	if len(v.FailIfNoneMatchesRegexp) > 0 && !anyMatch {
		logger.Error("None of the RRs did matched any regexp")
		return false
	}
	return true
}

// validRcode checks rcode in the response against a list of valid rcodes.
func validRcode(rcode int, valid []string, logger *slog.Logger) bool {
	var validRcodes []int
	// If no list of valid rcodes is specified, only NOERROR is considered valid.
	if valid == nil {
		validRcodes = append(validRcodes, dns.StringToRcode["NOERROR"])
	} else {
		for _, rcode := range valid {
			rc, ok := dns.StringToRcode[rcode]
			if !ok {
				logger.Error("Invalid rcode", "rcode", rcode, "known_rcode", dns.RcodeToString)
				return false
			}
			validRcodes = append(validRcodes, rc)
		}
	}
	if slices.Contains(validRcodes, rcode) {
		logger.Debug("Rcode is valid", "rcode", rcode, "string_rcode", dns.RcodeToString[rcode])
		return true
	}
	logger.Error("Rcode is not one of the valid rcodes", "rcode", rcode, "string_rcode", dns.RcodeToString[rcode], "valid_rcodes", validRcodes)
	return false
}

func ProbeDNS(ctx context.Context, target string, module config.Module, registry *prometheus.Registry, logger *slog.Logger) bool {
	snap := &dnsProbeSnapshot{phase: dnsPhaseResolve}
	committer := newDNSProbeCommitter(registry, logger)
	// Every exit path funnels through one commit and one idempotent cleanup, so
	// a late task can never write after termination and temporary resources are
	// released at most once.
	defer committer.cleanup()

	qc := uint16(dns.ClassINET)
	if module.DNS.QueryClass != "" {
		var ok bool
		qc, ok = dns.StringToClass[module.DNS.QueryClass]
		if !ok {
			logger.Error("Invalid query class", "Class seen", module.DNS.QueryClass, "Existing classes", dns.ClassToString)
			committer.commit(snap, false)
			return false
		}
	}

	qt := dns.TypeANY
	if module.DNS.QueryType != "" {
		var ok bool
		qt, ok = dns.StringToType[module.DNS.QueryType]
		if !ok {
			logger.Error("Invalid query type", "Type seen", module.DNS.QueryType, "Existing types", dns.TypeToString)
			committer.commit(snap, false)
			return false
		}
	}

	var dialProtocol string
	if module.DNS.TransportProtocol == "" {
		module.DNS.TransportProtocol = "udp"
	}
	if module.DNS.TransportProtocol != "udp" && module.DNS.TransportProtocol != "tcp" {
		logger.Error("Configuration error: Expected transport protocol udp or tcp", "protocol", module.DNS.TransportProtocol)
		committer.commit(snap, false)
		return false
	}

	// Phase 1: resolve. chooseProtocol publishes its own lookup-time metrics
	// directly, which predates the staged snapshot; the staged value below keeps
	// the committed duration phase consistent with the historical output.
	targetAddr, port, err := net.SplitHostPort(target)
	if err != nil {
		// Target only contains host so fallback to default port and set targetAddr as target.
		if module.DNS.DNSOverTLS {
			port = "853"
		} else {
			port = "53"
		}
		targetAddr = target
	}
	ip, lookupTime, err := chooseProtocol(ctx, module.DNS.IPProtocol, module.DNS.IPProtocolFallback, targetAddr, registry, logger)
	if err != nil {
		logger.Error("Error resolving address", "err", err)
		committer.commit(snap, false)
		return false
	}
	snap.lookupSeconds = lookupTime
	targetIP := net.JoinHostPort(ip.String(), port)

	if ip.IP.To4() == nil {
		dialProtocol = module.DNS.TransportProtocol + "6"
	} else {
		dialProtocol = module.DNS.TransportProtocol + "4"
	}

	if module.DNS.DNSOverTLS {
		if module.DNS.TransportProtocol == "tcp" {
			dialProtocol += "-tls"
		} else {
			logger.Error("Configuration error: Expected transport protocol tcp for DoT", "protocol", module.DNS.TransportProtocol)
			committer.commit(snap, false)
			return false
		}
	}

	client := new(dns.Client)
	client.Net = dialProtocol

	if module.DNS.DNSOverTLS {
		tlsConfig, err := pconfig.NewTLSConfig(&module.DNS.TLSConfig)
		if err != nil {
			logger.Error("Failed to create TLS configuration", "err", err)
			committer.commit(snap, false)
			return false
		}
		if tlsConfig.ServerName == "" {
			// Use target-hostname as default for TLS-servername.
			tlsConfig.ServerName = targetAddr
		}

		client.TLSConfig = tlsConfig
	}

	// Use configured SourceIPAddress.
	if len(module.DNS.SourceIPAddress) > 0 {
		srcIP := net.ParseIP(module.DNS.SourceIPAddress)
		if srcIP == nil {
			logger.Error("Error parsing source ip address", "srcIP", module.DNS.SourceIPAddress)
			committer.commit(snap, false)
			return false
		}
		logger.Debug("Using local address", "srcIP", srcIP)
		client.Dialer = &net.Dialer{}
		if module.DNS.TransportProtocol == "tcp" {
			client.Dialer.LocalAddr = &net.TCPAddr{IP: srcIP}
		} else {
			client.Dialer.LocalAddr = &net.UDPAddr{IP: srcIP}
		}
	}

	msg := new(dns.Msg)
	msg.Id = dns.Id()
	msg.RecursionDesired = module.DNS.Recursion
	msg.Question = make([]dns.Question, 1)
	msg.Question[0] = dns.Question{Name: dns.Fqdn(module.DNS.QueryName), Qtype: qt, Qclass: qc}

	// Phase 2: query. The exchange runs in a task whose result is staged rather
	// than published. Cancelling the task context on exit makes a late task
	// unable to outlive the probe, and the buffered channel guarantees it never
	// blocks on a rejected result.
	snap.phase = dnsPhaseQuery
	queryCtx, cancelQuery := context.WithCancel(ctx)
	committer.registerCleanup(cancelQuery)

	logger.Debug("Making DNS query", "target", targetIP, "dial_protocol", dialProtocol, "query", module.DNS.QueryName, "type", qt, "class", qc)
	timeoutDeadline, _ := ctx.Deadline()
	client.Timeout = time.Until(timeoutDeadline)
	requestStart := time.Now()

	resultCh := make(chan dnsQueryResult, 1)
	go func() {
		// ExchangeContext honours queryCtx cancellation, so termination aborts
		// an in-flight query instead of leaving the task running until timeout.
		response, rtt, exchangeErr := client.ExchangeContext(queryCtx, msg, targetIP)
		// The channel is buffered, so this never blocks even if the probe has
		// already terminated and nobody reads the result.
		resultCh <- dnsQueryResult{response: response, rtt: rtt, err: exchangeErr}
	}()

	var queryResult dnsQueryResult
	select {
	case queryResult = <-resultCh:
	case <-queryCtx.Done():
		// Termination (parent timeout or cancellation) wins: stage no response
		// and commit an explicit failure. Any result the goroutine later emits
		// is rejected by the commit guard and never reaches the registry.
		logger.Error("DNS query terminated before a response was committed", "err", queryCtx.Err())
		committer.commit(snap, false)
		return false
	}

	// The rtt value returned from client.Exchange includes only the time to
	// exchange messages with the server _after_ the connection is created.
	// We compute the connection time as the total time for the operation
	// minus the time for the actual request rtt.
	snap.connectSeconds = (time.Since(requestStart) - queryResult.rtt).Seconds()
	snap.requestSeconds = queryResult.rtt.Seconds()
	if queryResult.err != nil {
		logger.Error("Error while sending a DNS query", "err", queryResult.err)
		committer.commit(snap, false)
		return false
	}
	response := queryResult.response
	logger.Debug("Got response", "response", response)
	snap.queryOK = true

	// Phase 3: classify. Observations are staged on the snapshot first; only the
	// final commit makes them visible, so a failed classification cannot leave
	// half-published state behind.
	snap.phase = dnsPhaseClassify
	snap.answerRRS = float64(len(response.Answer))
	snap.authorityRRS = float64(len(response.Ns))
	snap.additionalRRS = float64(len(response.Extra))

	if qt == dns.TypeSOA {
		for _, a := range response.Answer {
			if soa, ok := a.(*dns.SOA); ok {
				snap.soaSerial = float64(soa.Serial)
				snap.hasSOASerial = true
			}
		}
	}

	// A truncated UDP reply (TC bit set) only carries a partial answer set: the
	// omitted records can change the rcode/RR classification, so classifying it
	// as a success is wrong. Treat truncation as an explicit failure regardless
	// of the rcode, including NXDOMAIN, and keep the last committed snapshot
	// rather than overwriting it with the partial response.
	if response.Truncated {
		logger.Error("DNS response is truncated; the partial answer cannot be classified as success",
			"rcode", dns.RcodeToString[response.Rcode], "answer_rrs", len(response.Answer))
		committer.commit(snap, false)
		return false
	}

	if !validRcode(response.Rcode, module.DNS.ValidRcodes, logger) {
		committer.commit(snap, false)
		return false
	}
	logger.Debug("Validating Answer RRs")
	if !validRRs(&response.Answer, &module.DNS.ValidateAnswer, logger) {
		logger.Error("Answer RRs validation failed")
		committer.commit(snap, false)
		return false
	}
	logger.Debug("Validating Authority RRs")
	if !validRRs(&response.Ns, &module.DNS.ValidateAuthority, logger) {
		logger.Error("Authority RRs validation failed")
		committer.commit(snap, false)
		return false
	}
	logger.Debug("Validating Additional RRs")
	if !validRRs(&response.Extra, &module.DNS.ValidateAdditional, logger) {
		logger.Error("Additional RRs validation failed")
		committer.commit(snap, false)
		return false
	}

	committer.commit(snap, true)
	return true
}
