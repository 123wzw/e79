package masking

import (
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
)

const (
	maxCacheSize = 10000
	workerCount  = 4
)

type MaskingRuleV2 struct {
	ID          string        `json:"id"`
	Name        string        `json:"name"`
	Pattern     string        `json:"pattern"`
	Replacement string        `json:"replacement"`
	Enabled     bool          `json:"enabled"`
	regex       *regexp.Regexp
	fastCheck   []byte
}

type EngineV2 struct {
	rules        []*MaskingRuleV2
	cache        *lruCache
	workerPool   chan struct{}
	stats        *EngineStats
	fastMatch    *regexp.Regexp
	enabledRules []*MaskingRuleV2
	mu           sync.RWMutex
}

type EngineStats struct {
	TotalProcessed  int64
	CacheHits       int64
	CacheMisses     int64
	TotalMasked     int64
	AvgProcessTime  int64
}

type lruCache struct {
	items map[string]*cacheItem
	order []string
	size  int
	mu    sync.Mutex
}

type cacheItem struct {
	value    string
	masked   bool
	priority int
}

func NewEngineV2() *EngineV2 {
	e := &EngineV2{
		rules:      make([]*MaskingRuleV2, 0),
		cache:      newLRUCache(maxCacheSize),
		workerPool: make(chan struct{}, workerCount),
		stats:      &EngineStats{},
	}
	e.rebuildFastMatch()
	return e
}

func newLRUCache(size int) *lruCache {
	return &lruCache{
		items: make(map[string]*cacheItem, size),
		order: make([]string, 0, size),
		size:  size,
	}
}

func (c *lruCache) Get(key string) (string, bool, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	item, exists := c.items[key]
	if !exists {
		return "", false, false
	}

	item.priority++
	return item.value, item.masked, true
}

func (c *lruCache) Set(key, value string, masked bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if _, exists := c.items[key]; exists {
		c.items[key].value = value
		c.items[key].masked = masked
		return
	}

	if len(c.items) >= c.size {
		c.evict()
	}

	c.items[key] = &cacheItem{
		value:    value,
		masked:   masked,
		priority: 0,
	}
	c.order = append(c.order, key)
}

func (c *lruCache) evict() {
	if len(c.order) == 0 {
		return
	}

	minPriority := int(^uint(0) >> 1)
	minIndex := 0

	for i, key := range c.order {
		if item, exists := c.items[key]; exists && item.priority < minPriority {
			minPriority = item.priority
			minIndex = i
		}
	}

	keyToRemove := c.order[minIndex]
	delete(c.items, keyToRemove)
	c.order = append(c.order[:minIndex], c.order[minIndex+1:]...)
}

func (e *EngineV2) LoadDefaultRules() {
	defaultRules := []*MaskingRuleV2{
		{
			ID:          "phone",
			Name:        "手机号脱敏",
			Pattern:     `(\d{3})\d{4}(\d{4})`,
			Replacement: "$1****$2",
			Enabled:     true,
			fastCheck:   []byte("13,15,17,18,19"),
		},
		{
			ID:          "idcard",
			Name:        "身份证号脱敏",
			Pattern:     `(\d{6})\d{8}(\d{4})`,
			Replacement: "$1********$2",
			Enabled:     true,
			fastCheck:   []byte("110,120,310,320,330,340,350,360,370,410,420,430,440,450,460,500,510,520,530,540,610,620,630,640,650"),
		},
		{
			ID:          "email",
			Name:        "邮箱脱敏",
			Pattern:     `([a-zA-Z0-9._%+-]{1,3})[a-zA-Z0-9._%+-]*(@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})`,
			Replacement: "$1***$2",
			Enabled:     true,
			fastCheck:   []byte("@"),
		},
		{
			ID:          "bankcard",
			Name:        "银行卡号脱敏",
			Pattern:     `(\d{4})\d{8,12}(\d{4})`,
			Replacement: "$1********$2",
			Enabled:     true,
			fastCheck:   []byte("622,621,620,421,436,518,524,525,526,531,532,535,536,541,542,543,544,545,547,548,549"),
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

	e.rebuildFastMatch()
	e.rebuildEnabledRules()
}

func (e *EngineV2) rebuildEnabledRules() {
	e.mu.Lock()
	defer e.mu.Unlock()

	e.enabledRules = make([]*MaskingRuleV2, 0, len(e.rules))
	for _, rule := range e.rules {
		if rule.Enabled {
			e.enabledRules = append(e.enabledRules, rule)
		}
	}
}

func (e *EngineV2) rebuildFastMatch() {
	patterns := make([]string, 0)
	for _, rule := range e.rules {
		if rule.Enabled {
			patterns = append(patterns, rule.Pattern)
		}
	}

	if len(patterns) > 0 {
		combined := strings.Join(patterns, "|")
		e.fastMatch, _ = regexp.Compile(combined)
	}
}

func (e *EngineV2) Mask(data string) string {
	atomic.AddInt64(&e.stats.TotalProcessed, 1)

	if data == "" {
		return data
	}

	if cached, masked, hit := e.cache.Get(data); hit {
		atomic.AddInt64(&e.stats.CacheHits, 1)
		return cached
	}

	atomic.AddInt64(&e.stats.CacheMisses, 1)

	if e.fastMatch != nil && !e.fastMatch.MatchString(data) {
		e.cache.Set(data, data, false)
		return data
	}

	result := data
	e.mu.RLock()
	rules := e.enabledRules
	e.mu.RUnlock()

	maskedCount := 0
	for _, rule := range rules {
		if rule.regex != nil {
			newResult := rule.regex.ReplaceAllString(result, rule.Replacement)
			if newResult != result {
				maskedCount++
			}
			result = newResult
		}
	}

	if maskedCount > 0 {
		atomic.AddInt64(&e.stats.TotalMasked, int64(maskedCount))
	}

	e.cache.Set(data, result, maskedCount > 0)
	return result
}

func (e *EngineV2) MaskParallel(data []string) []string {
	results := make([]string, len(data))
	var wg sync.WaitGroup

	chunkSize := (len(data) + workerCount - 1) / workerCount

	for i := 0; i < len(data); i += chunkSize {
		end := i + chunkSize
		if end > len(data) {
			end = len(data)
		}

		wg.Add(1)
		go func(start, e int) {
			defer wg.Done()
			for j := start; j < e; j++ {
				results[j] = e.Mask(data[j])
			}
		}(i, end)
	}

	wg.Wait()
	return results
}

func (e *EngineV2) GetRules() []*MaskingRuleV2 {
	e.mu.RLock()
	defer e.mu.RUnlock()

	result := make([]*MaskingRuleV2, len(e.rules))
	copy(result, e.rules)
	return result
}

func (e *EngineV2) AddRule(rule *MaskingRuleV2) error {
	regex, err := regexp.Compile(rule.Pattern)
	if err != nil {
		return err
	}
	rule.regex = regex

	e.mu.Lock()
	e.rules = append(e.rules, rule)
	e.mu.Unlock()

	e.rebuildEnabledRules()
	e.rebuildFastMatch()
	e.cache.Clear()

	return nil
}

func (e *EngineV2) ToggleRule(ruleID string, enabled bool) {
	e.mu.Lock()
	for _, rule := range e.rules {
		if rule.ID == ruleID {
			rule.Enabled = enabled
			break
		}
	}
	e.mu.Unlock()

	e.rebuildEnabledRules()
	e.rebuildFastMatch()
	e.cache.Clear()
}

func (e *EngineV2) GetStats() *EngineStats {
	return &EngineStats{
		TotalProcessed: atomic.LoadInt64(&e.stats.TotalProcessed),
		CacheHits:      atomic.LoadInt64(&e.stats.CacheHits),
		CacheMisses:    atomic.LoadInt64(&e.stats.CacheMisses),
		TotalMasked:    atomic.LoadInt64(&e.stats.TotalMasked),
	}
}

func (e *EngineV2) GetCacheHitRate() float64 {
	hits := atomic.LoadInt64(&e.stats.CacheHits)
	misses := atomic.LoadInt64(&e.stats.CacheMisses)
	total := hits + misses
	if total == 0 {
		return 0
	}
	return float64(hits) / float64(total)
}

func (c *lruCache) Clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.items = make(map[string]*cacheItem, c.size)
	c.order = make([]string, 0, c.size)
}

func (e *EngineV2) ContainsSensitive(data string) bool {
	if e.fastMatch == nil {
		return false
	}
	return e.fastMatch.MatchString(data)
}

func (e *EngineV2) MaskSQL(sql string) string {
	atomic.AddInt64(&e.stats.TotalProcessed, 1)

	if sql == "" {
		return sql
	}

	if cached, _, hit := e.cache.Get(sql); hit {
		atomic.AddInt64(&e.stats.CacheHits, 1)
		return cached
	}

	atomic.AddInt64(&e.stats.CacheMisses, 1)

	pattern := regexp.MustCompile(`'([^']+)'`)
	result := pattern.ReplaceAllStringFunc(sql, func(match string) string {
		original := match[1 : len(match)-1]
		masked := e.Mask(original)
		return "'" + masked + "'"
	})

	e.cache.Set(sql, result, result != sql)
	return result
}
