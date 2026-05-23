package accesscontrol

import (
	"net"
	"strings"
	"sync"
	"time"
)

type PolicyType string

const (
	PolicyAllow PolicyType = "allow"
	PolicyDeny  PolicyType = "deny"
)

type PolicyAction string

const (
	ActionAllow    PolicyAction = "allow"
	ActionDeny     PolicyAction = "deny"
	ActionMaskOnly PolicyAction = "mask_only"
)

type TimeRange struct {
	Enabled  bool   `json:"enabled"`
	Start    string `json:"start"`
	End      string `json:"end"`
	Weekdays []int  `json:"weekdays"`
}

type AccessPolicy struct {
	ID          string       `json:"id"`
	Name        string       `json:"name"`
	Description string       `json:"description"`
	Enabled     bool         `json:"enabled"`
	Priority    int          `json:"priority"`
	Type        PolicyType   `json:"type"`
	Action      PolicyAction `json:"action"`

	Users       []string   `json:"users"`
	IPs         []string   `json:"ips"`
	Databases   []string   `json:"databases"`
	Tables      []string   `json:"tables"`
	SQLTypes    []string   `json:"sql_types"`
	TimeRange   TimeRange  `json:"time_range"`

	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

type AccessRequest struct {
	User        string
	IP          string
	Database    string
	SQL         string
	SQLType     string
	Tables      []string
	RequestTime time.Time
}

type AccessDecision struct {
	Allowed    bool
	Action     PolicyAction
	PolicyID   string
	PolicyName string
	Reason     string
}

type PolicyEngine struct {
	policies []*AccessPolicy
	mu       sync.RWMutex
}

func NewPolicyEngine() *PolicyEngine {
	return &PolicyEngine{
		policies: make([]*AccessPolicy, 0),
	}
}

func (e *PolicyEngine) AddPolicy(policy *AccessPolicy) {
	e.mu.Lock()
	defer e.mu.Unlock()
	policy.CreatedAt = time.Now()
	policy.UpdatedAt = time.Now()
	e.policies = append(e.policies, policy)
	e.sortPolicies()
}

func (e *PolicyEngine) UpdatePolicy(policy *AccessPolicy) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for i, p := range e.policies {
		if p.ID == policy.ID {
			policy.CreatedAt = p.CreatedAt
			policy.UpdatedAt = time.Now()
			e.policies[i] = policy
			e.sortPolicies()
			return
		}
	}
}

func (e *PolicyEngine) DeletePolicy(id string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for i, p := range e.policies {
		if p.ID == id {
			e.policies = append(e.policies[:i], e.policies[i+1:]...)
			return
		}
	}
}

func (e *PolicyEngine) GetPolicies() []*AccessPolicy {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.policies
}

func (e *PolicyEngine) GetPolicy(id string) *AccessPolicy {
	e.mu.RLock()
	defer e.mu.RUnlock()
	for _, p := range e.policies {
		if p.ID == id {
			return p
		}
	}
	return nil
}

func (e *PolicyEngine) sortPolicies() {
	for i := range e.policies {
		for j := i + 1; j < len(e.policies); j++ {
			if e.policies[i].Priority < e.policies[j].Priority {
				e.policies[i], e.policies[j] = e.policies[j], e.policies[i]
			}
		}
	}
}

func (e *PolicyEngine) Evaluate(req *AccessRequest) *AccessDecision {
	e.mu.RLock()
	defer e.mu.RUnlock()

	for _, policy := range e.policies {
		if !policy.Enabled {
			continue
		}
		if e.matchesPolicy(policy, req) {
			if policy.Type == PolicyDeny {
				return &AccessDecision{
					Allowed:    false,
					Action:     ActionDeny,
					PolicyID:   policy.ID,
					PolicyName: policy.Name,
					Reason:     "匹配拒绝策略: " + policy.Name,
				}
			}
			return &AccessDecision{
				Allowed:    true,
				Action:     policy.Action,
				PolicyID:   policy.ID,
				PolicyName: policy.Name,
				Reason:     "匹配允许策略: " + policy.Name,
			}
		}
	}

	return &AccessDecision{
		Allowed: true,
		Action:  ActionAllow,
		Reason:  "默认允许",
	}
}

func (e *PolicyEngine) matchesPolicy(policy *AccessPolicy, req *AccessRequest) bool {
	if len(policy.Users) > 0 && !contains(policy.Users, req.User) {
		return false
	}

	if len(policy.IPs) > 0 && !e.matchIPs(policy.IPs, req.IP) {
		return false
	}

	if len(policy.Databases) > 0 && !contains(policy.Databases, req.Database) {
		return false
	}

	if len(policy.Tables) > 0 && !e.matchTables(policy.Tables, req.Tables) {
		return false
	}

	if len(policy.SQLTypes) > 0 && !contains(policy.SQLTypes, req.SQLType) {
		return false
	}

	if policy.TimeRange.Enabled && !e.matchTimeRange(&policy.TimeRange, req.RequestTime) {
		return false
	}

	return true
}

func (e *PolicyEngine) matchIPs(allowedIPs []string, clientIP string) bool {
	for _, ip := range allowedIPs {
		if strings.Contains(ip, "/") {
			_, ipNet, err := net.ParseCIDR(ip)
			if err == nil && ipNet.Contains(net.ParseIP(clientIP)) {
				return true
			}
		} else if ip == clientIP {
			return true
		}
	}
	return false
}

func (e *PolicyEngine) matchTables(allowedTables []string, reqTables []string) bool {
	for _, t := range reqTables {
		if contains(allowedTables, t) {
			return true
		}
	}
	return false
}

func (e *PolicyEngine) matchTimeRange(tr *TimeRange, t time.Time) bool {
	if !tr.Enabled {
		return true
	}

	weekday := int(t.Weekday())
	if len(tr.Weekdays) > 0 && !containsInt(tr.Weekdays, weekday) {
		return false
	}

	if tr.Start != "" && tr.End != "" {
		now := t.Format("15:04")
		if now < tr.Start || now > tr.End {
			return false
		}
	}

	return true
}

func contains(slice []string, item string) bool {
	for _, s := range slice {
		if s == item {
			return true
		}
	}
	return false
}

func containsInt(slice []int, item int) bool {
	for _, i := range slice {
		if i == item {
			return true
		}
	}
	return false
}

func (e *PolicyEngine) LoadDefaultPolicies() {
	defaultDeny := &AccessPolicy{
		ID:          "default-deny",
		Name:        "默认拒绝策略",
		Description: "拒绝外部IP访问敏感表",
		Enabled:     true,
		Priority:    100,
		Type:        PolicyDeny,
		Action:      ActionDeny,
		IPs:         []string{"0.0.0.0/0"},
		Tables:      []string{"users", "accounts", "credit_cards"},
	}
	e.AddPolicy(defaultDeny)
}
