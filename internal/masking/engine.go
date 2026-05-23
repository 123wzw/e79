package masking

import (
	"regexp"
	"strings"
)

type MaskingRule struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Pattern     string `json:"pattern"`
	Replacement string `json:"replacement"`
	Enabled     bool   `json:"enabled"`
	regex       *regexp.Regexp
}

type Engine struct {
	rules []*MaskingRule
}

func NewEngine() *Engine {
	return &Engine{
		rules: make([]*MaskingRule, 0),
	}
}

func (e *Engine) LoadDefaultRules() {
	defaultRules := []*MaskingRule{
		{
			ID:          "phone",
			Name:        "手机号脱敏",
			Pattern:     `(\d{3})\d{4}(\d{4})`,
			Replacement: "$1****$2",
			Enabled:     true,
		},
		{
			ID:          "idcard",
			Name:        "身份证号脱敏",
			Pattern:     `(\d{6})\d{8}(\d{4})`,
			Replacement: "$1********$2",
			Enabled:     true,
		},
		{
			ID:          "email",
			Name:        "邮箱脱敏",
			Pattern:     `([a-zA-Z0-9._%+-]{1,3})[a-zA-Z0-9._%+-]*(@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})`,
			Replacement: "$1***$2",
			Enabled:     true,
		},
		{
			ID:          "bankcard",
			Name:        "银行卡号脱敏",
			Pattern:     `(\d{4})\d{8,12}(\d{4})`,
			Replacement: "$1********$2",
			Enabled:     true,
		},
		{
			ID:          "name",
			Name:        "姓名脱敏",
			Pattern:     `([\u4e00-\u9fa5]{1})([\u4e00-\u9fa5]+)`,
			Replacement: "$1*",
			Enabled:     false,
		},
	}

	for _, rule := range defaultRules {
		if regex, err := regexp.Compile(rule.Pattern); err == nil {
			rule.regex = regex
			e.rules = append(e.rules, rule)
		}
	}
}

func (e *Engine) AddRule(rule *MaskingRule) error {
	regex, err := regexp.Compile(rule.Pattern)
	if err != nil {
		return err
	}
	rule.regex = regex
	e.rules = append(e.rules, rule)
	return nil
}

func (e *Engine) RemoveRule(ruleID string) {
	for i, rule := range e.rules {
		if rule.ID == ruleID {
			e.rules = append(e.rules[:i], e.rules[i+1:]...)
			break
		}
	}
}

func (e *Engine) GetRules() []*MaskingRule {
	return e.rules
}

func (e *Engine) Mask(data string) string {
	result := data
	for _, rule := range e.rules {
		if rule.Enabled && rule.regex != nil {
			result = rule.regex.ReplaceAllString(result, rule.Replacement)
		}
	}
	return result
}

func (e *Engine) MaskMap(data map[string]interface{}) map[string]interface{} {
	result := make(map[string]interface{})
	for k, v := range data {
		switch val := v.(type) {
		case string:
			result[k] = e.Mask(val)
		case []byte:
			result[k] = e.Mask(string(val))
		case map[string]interface{}:
			result[k] = e.MaskMap(val)
		default:
			result[k] = v
		}
	}
	return result
}

func (e *Engine) TestRule(ruleID, testText string) (string, bool) {
	for _, rule := range e.rules {
		if rule.ID == ruleID && rule.regex != nil {
			if rule.regex.MatchString(testText) {
				return rule.regex.ReplaceAllString(testText, rule.Replacement), true
			}
		}
	}
	return testText, false
}

func (e *Engine) UpdateRule(ruleID, pattern, replacement string, enabled bool) error {
	for _, rule := range e.rules {
		if rule.ID == ruleID {
			regex, err := regexp.Compile(pattern)
			if err != nil {
				return err
			}
			rule.Pattern = pattern
			rule.Replacement = replacement
			rule.Enabled = enabled
			rule.regex = regex
			return nil
		}
	}
	return nil
}

func (e *Engine) ToggleRule(ruleID string, enabled bool) {
	for _, rule := range e.rules {
		if rule.ID == ruleID {
			rule.Enabled = enabled
			break
		}
	}
}

func (e *Engine) ContainsSensitive(data string) bool {
	for _, rule := range e.rules {
		if rule.Enabled && rule.regex != nil {
			if rule.regex.MatchString(data) {
				return true
			}
		}
	}
	return false
}

func (e *Engine) SensitiveCount(data string) map[string]int {
	counts := make(map[string]int)
	for _, rule := range e.rules {
		if rule.Enabled && rule.regex != nil {
			matches := rule.regex.FindAllString(data, -1)
			counts[rule.ID] = len(matches)
		}
	}
	return counts
}

func (e *Engine) MaskJSON(data []byte) []byte {
	str := string(data)
	return []byte(e.Mask(str))
}

func IsSensitiveField(fieldName string) bool {
	sensitiveFields := []string{
		"phone", "mobile", "telephone",
		"idcard", "id_card", "identity",
		"email", "mail",
		"bankcard", "card_no", "credit_card",
		"password", "passwd", "pwd",
		"address", "addr",
		"name", "username", "realname",
	}

	fieldLower := strings.ToLower(fieldName)
	for _, sensitive := range sensitiveFields {
		if strings.Contains(fieldLower, sensitive) {
			return true
		}
	}
	return false
}
