package dnsfilter

import (
	"strings"
)

// Decisions the policy engine can reach.
const (
	DecisionBlocked  = "blocked"
	DecisionObserved = "observed" // matched a threat feed but only recorded
	DecisionAllowed  = "allowed"  // an allow rule or allowed category matched
	DecisionNone     = "none"
)

// Decision is the policy outcome for one query.
type Decision struct {
	Action string
	Reason string
}

// Engine decides what to do with a query from a client. The same engine
// generates the resolver configuration and annotates logged queries, so the
// two cannot disagree.
type Engine struct {
	cfg     *Config
	feeds   map[string]Feed
	domains map[string]map[string]struct{} // feed name -> domain set
	rules   []Rule
	devices map[string]Device
}

// NewEngine builds an engine from the configuration, the stored feed data and
// the active rules.
func NewEngine(cfg *Config, feedDomains map[string][]string, rules []Rule) *Engine {
	e := &Engine{cfg: cfg, feeds: map[string]Feed{}, domains: map[string]map[string]struct{}{}, rules: rules, devices: map[string]Device{}}
	for _, f := range cfg.Feeds {
		e.feeds[f.Name] = f
		set := make(map[string]struct{}, len(feedDomains[f.Name]))
		for _, d := range feedDomains[f.Name] {
			set[d] = struct{}{}
		}
		e.domains[f.Name] = set
	}
	for _, d := range cfg.Devices {
		e.devices[d.IP] = d
	}
	return e
}

func ancestors(name string) []string {
	parts := strings.Split(name, ".")
	var out []string
	for i := 0; i+1 < len(parts); i++ {
		out = append(out, strings.Join(parts[i:], "."))
	}
	return out
}

func labels(name string) int { return strings.Count(name, ".") + 1 }

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// categoryAction is the action for a category as seen by one client.
func (e *Engine) categoryAction(category, clientIP string, f Feed) (string, string) {
	if d, ok := e.devices[clientIP]; ok {
		if contains(d.Allow, category) {
			return ActionAllow, "allowed for this device"
		}
		if contains(d.Block, category) {
			return ActionBlock, "blocked for this device"
		}
	}
	act := e.cfg.Action(category)
	if act == ActionBlock && f.Confidence < e.cfg.BlockConfidence {
		return ActionObserve, "confidence below the blocking threshold"
	}
	return act, ""
}

// Decide returns the policy decision for qname from clientIP. An empty
// clientIP means "a device with no overrides".
func (e *Engine) Decide(clientIP, qname string) Decision {
	name, ok := NormalizeDomain(qname)
	if !ok {
		return Decision{Action: DecisionNone}
	}
	anc := ancestors(name)

	// Explicit rules win over feeds; the most specific rule wins, and allow
	// beats deny at equal specificity.
	var best *Rule
	for i := range e.rules {
		r := &e.rules[i]
		if r.DeviceIP != "" && r.DeviceIP != clientIP {
			continue
		}
		if !contains(anc, r.Domain) {
			continue
		}
		if best == nil || labels(r.Domain) > labels(best.Domain) || (labels(r.Domain) == labels(best.Domain) && r.Kind == "allow" && best.Kind == "deny") {
			best = r
		}
	}
	if best != nil {
		if best.Kind == "allow" {
			return Decision{Action: DecisionAllowed, Reason: "allow rule for " + best.Domain}
		}
		return Decision{Action: DecisionBlocked, Reason: "deny rule for " + best.Domain}
	}

	rank := map[string]int{ActionAllow: 1, ActionObserve: 2, ActionBlock: 3}
	var chosen string
	var reason string
	for _, f := range e.cfg.Feeds {
		set := e.domains[f.Name]
		matched := false
		for _, a := range anc {
			if _, ok := set[a]; ok {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		act, why := e.categoryAction(f.Category, clientIP, f)
		if rank[act] > rank[chosen] {
			chosen = act
			reason = "feed " + f.Name + " (" + f.Category + ")"
			if why != "" {
				reason += ": " + why
			}
		}
	}
	switch chosen {
	case ActionBlock:
		return Decision{Action: DecisionBlocked, Reason: reason}
	case ActionObserve:
		return Decision{Action: DecisionObserved, Reason: reason}
	case ActionAllow:
		return Decision{Action: DecisionAllowed, Reason: reason}
	}
	return Decision{Action: DecisionNone}
}
