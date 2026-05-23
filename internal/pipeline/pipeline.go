package pipeline

import (
	"db-security-gateway/internal/crypto"
	"db-security-gateway/internal/masking"
	"db-security-gateway/internal/sqlparser"
	"sync"
	"sync/atomic"
	"time"
)

type Pipeline struct {
	keyManager  *crypto.KeyManager
	maskingV2   *masking.EngineV2
	sqlParser   *sqlparser.SQLExtractor
	workerPool  chan struct{}
	stats       *PipelineStats
}

type PipelineStats struct {
	TotalRequests   int64
	TotalProcessed  int64
	AvgLatencyNs    int64
	MaxLatencyNs    int64
	MinLatencyNs    int64
	Errors          int64
}

type ProcessTask struct {
	SQL         string
	IsQuery     bool
	Result      chan *ProcessResult
	StartTime   time.Time
}

type ProcessResult struct {
	OriginalSQL  string
	ProcessedSQL string
	Masked       bool
	Encrypted    bool
	Latency      time.Duration
	Error        error
}

const (
	defaultWorkerCount = 16
	maxQueueSize      = 10000
)

func NewPipeline(km *crypto.KeyManager) *Pipeline {
	maskingEngine := masking.NewEngineV2()
	maskingEngine.LoadDefaultRules()

	return &Pipeline{
		keyManager: km,
		maskingV2:   maskingEngine,
		sqlParser:   sqlparser.GetExtractor(),
		workerPool:  make(chan struct{}, defaultWorkerCount),
		stats:       &PipelineStats{},
	}
}

func (p *Pipeline) ProcessSQLAsync(sql string, isQuery bool) <-chan *ProcessResult {
	resultChan := make(chan *ProcessResult, 1)

	task := &ProcessTask{
		SQL:       sql,
		IsQuery:   isQuery,
		Result:    resultChan,
		StartTime: time.Now(),
	}

	atomic.AddInt64(&p.stats.TotalRequests, 1)

	go p.processTask(task)
	return resultChan
}

func (p *Pipeline) ProcessSQLSync(sql string, isQuery bool) *ProcessResult {
	atomic.AddInt64(&p.stats.TotalRequests, 1)
	startTime := time.Now()

	result := &ProcessResult{
		OriginalSQL:  sql,
		ProcessedSQL: sql,
	}

	tokens := p.sqlParser.ExtractTokens(sql)

	if len(tokens.Values) > 0 {
		for _, value := range tokens.Values {
			masked := p.maskingV2.Mask(value)
			if masked != value {
				result.ProcessedSQL = p.sqlParser.MaskSQL(result.ProcessedSQL, func(s string) string {
					return p.maskingV2.Mask(s)
				})
				result.Masked = true
				break
			}
		}
	}

	latency := time.Since(startTime)
	result.Latency = latency
	p.updateStats(latency)
	atomic.AddInt64(&p.stats.TotalProcessed, 1)

	return result
}

func (p *Pipeline) processTask(task *ProcessTask) {
	p.workerPool <- struct{}{}
	defer func() { <-p.workerPool }()

	result := &ProcessResult{
		OriginalSQL:  task.SQL,
		ProcessedSQL: task.SQL,
	}

	defer func() {
		if r := recover(); r != nil {
			atomic.AddInt64(&p.stats.Errors, 1)
			result.Error = r.(error)
		}
		result.Latency = time.Since(task.StartTime)
		p.updateStats(result.Latency)
		atomic.AddInt64(&p.stats.TotalProcessed, 1)
		task.Result <- result
		close(task.Result)
	}()

	tokens := p.sqlParser.ExtractTokens(task.SQL)

	if len(tokens.Values) > 0 {
		result.ProcessedSQL = p.sqlParser.MaskSQL(result.ProcessedSQL, func(s string) string {
			return p.maskingV2.Mask(s)
		})
		result.Masked = result.ProcessedSQL != task.SQL
	}
}

func (p *Pipeline) updateStats(latency time.Duration) {
	latencyNs := latency.Nanoseconds()

	for {
		oldAvg := atomic.LoadInt64(&p.stats.AvgLatencyNs)
		oldCount := atomic.LoadInt64(&p.stats.TotalProcessed)
		newCount := oldCount + 1
		newAvg := (oldAvg*oldCount + latencyNs) / newCount

		if atomic.CompareAndSwapInt64(&p.stats.AvgLatencyNs, oldAvg, newAvg) {
			break
		}
	}

	for {
		oldMax := atomic.LoadInt64(&p.stats.MaxLatencyNs)
		if latencyNs <= oldMax {
			break
		}
		if atomic.CompareAndSwapInt64(&p.stats.MaxLatencyNs, oldMax, latencyNs) {
			break
		}
	}

	for {
		oldMin := atomic.LoadInt64(&p.stats.MinLatencyNs)
		if oldMin == 0 || latencyNs >= oldMin {
			if oldMin == 0 {
				atomic.StoreInt64(&p.stats.MinLatencyNs, latencyNs)
			}
			break
		}
		if atomic.CompareAndSwapInt64(&p.stats.MinLatencyNs, oldMin, latencyNs) {
			break
		}
	}
}

func (p *Pipeline) GetStats() *PipelineStats {
	return &PipelineStats{
		TotalRequests:  atomic.LoadInt64(&p.stats.TotalRequests),
		TotalProcessed: atomic.LoadInt64(&p.stats.TotalProcessed),
		AvgLatencyNs:   atomic.LoadInt64(&p.stats.AvgLatencyNs),
		MaxLatencyNs:   atomic.LoadInt64(&p.stats.MaxLatencyNs),
		MinLatencyNs:   atomic.LoadInt64(&p.stats.MinLatencyNs),
		Errors:         atomic.LoadInt64(&p.stats.Errors),
	}
}

func (p *Pipeline) GetMaskingEngine() *masking.EngineV2 {
	return p.maskingV2
}

func (p *Pipeline) ProcessBatchAsync(sqls []string, isQuery bool) <-chan []*ProcessResult {
	resultsChan := make(chan []*ProcessResult, 1)

	go func() {
		var wg sync.WaitGroup
		results := make([]*ProcessResult, len(sqls))

		for i, sql := range sqls {
			wg.Add(1)
			go func(idx int, s string) {
				defer wg.Done()
				results[idx] = p.ProcessSQLSync(s, isQuery)
			}(i, sql)
		}

		wg.Wait()
		resultsChan <- results
		close(resultsChan)
	}()

	return resultsChan
}

func (p *Pipeline) ResetStats() {
	atomic.StoreInt64(&p.stats.TotalRequests, 0)
	atomic.StoreInt64(&p.stats.TotalProcessed, 0)
	atomic.StoreInt64(&p.stats.AvgLatencyNs, 0)
	atomic.StoreInt64(&p.stats.MaxLatencyNs, 0)
	atomic.StoreInt64(&p.stats.MinLatencyNs, 0)
	atomic.StoreInt64(&p.stats.Errors, 0)
}
