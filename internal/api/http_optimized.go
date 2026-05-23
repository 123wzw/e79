package api

import (
	"context"
	"db-security-gateway/internal/accesscontrol"
	"db-security-gateway/internal/audit"
	"db-security-gateway/internal/config"
	"db-security-gateway/internal/crypto"
	"db-security-gateway/internal/masking"
	"db-security-gateway/internal/proxy"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gin-contrib/cors"
	"github.com/gin-gonic/gin"
)

type ServerV2 struct {
	cfg        *config.Config
	dbProxy    *proxy.ProxyOptimized
	keyManager *crypto.KeyManager
	masking     *masking.Engine
	httpServer  *http.Server
	logs        []LogEntry
	logsChan    chan LogEntry
}

type BenchmarkRequest struct {
	SQLCount int    `json:"sql_count"`
	SQLTemplate string `json:"sql_template"`
	Concurrent int    `json:"concurrent"`
}

type BenchmarkResult struct {
	TotalRequests    int64         `json:"total_requests"`
	SuccessCount  int64         `json:"success_count"`
	FailedCount   int64         `json:"failed_count"`
	TotalTime     time.Duration `json:"total_time"`
	AvgLatency    time.Duration `json:"avg_latency"`
	MinLatency    time.Duration `json:"min_latency"`
	MaxLatency    time.Duration `json:"max_latency"`
	QPS           float64       `json:"qps"`
	MaskingHits    int64         `json:"masking_hits"`
	CacheHitRate  float64       `json:"cache_hit_rate"`
}

type PerformanceStats struct {
	ProxyStats    *proxy.ProxyStatsV2    `json:"proxy_stats"`
	CryptoStats   *crypto.CryptoStats  `json:"crypto_stats"`
	MaskingStats  *masking.EngineStats `json:"masking_stats"`
	PipelineStats interface{}          `json:"pipeline_stats"`
	CacheHitRates map[string]float64   `json:"cache_hit_rates"`
}

func NewServerV2(cfg *config.Config, p *proxy.ProxyOptimized, km *crypto.KeyManager, me *masking.Engine) *ServerV2 {
	return &ServerV2{
		cfg:        cfg,
		dbProxy:    p,
		keyManager: km,
		masking:    me,
		logs:       make([]LogEntry, 0, 1000),
		logsChan:   make(chan LogEntry, 100),
	}
}

func (s *ServerV2) Start() error {
	gin.SetMode(gin.ReleaseMode)
	r := gin.Default()

	r.Use(cors.New(cors.Config{
		AllowOrigins:     []string{"*"},
		AllowMethods:     []string{"GET", "POST", "PUT", "DELETE", "OPTIONS"},
		AllowHeaders:     []string{"*"},
		ExposeHeaders:    []string{"Content-Length"},
		AllowCredentials: true,
		MaxAge:           12 * time.Hour,
	}))

	api := r.Group("/api")
	{
		api.GET("/status", s.getStatusV2)
		api.POST("/proxy/start", s.startProxyV2)
		api.POST("/proxy/stop", s.stopProxyV2)

		api.GET("/config", s.getConfig)
		api.PUT("/config", s.updateConfig)

		api.GET("/masking/rules", s.getMaskingRulesV2)
		api.POST("/masking/test", s.testMasking)

		api.POST("/crypto/encrypt", s.encryptText)
		api.POST("/crypto/decrypt", s.decryptText)

		api.GET("/performance", s.getPerformanceStats)
		api.POST("/benchmark/start", s.runBenchmark)
		api.POST("/benchmark/sql", s.benchmarkSQL)

		api.GET("/logs", s.getLogs)

		api.GET("/access/policies", s.getAccessPolicies)
		api.POST("/access/policies", s.createAccessPolicy)
		api.PUT("/access/policies/:id", s.updateAccessPolicy)
		api.DELETE("/access/policies/:id", s.deleteAccessPolicy)
		api.POST("/access/test", s.testAccessPolicy)

		api.GET("/audit/logs", s.getAuditLogs)
		api.GET("/audit/report", s.getAuditReport)
		api.POST("/audit/export", s.exportAuditLogs)
		api.GET("/audit/download/:filename", s.downloadAuditFile)
	}

	addr := fmt.Sprintf("%s:%d", s.cfg.API.Addr, s.cfg.API.Port)
	s.httpServer = &http.Server{
		Addr:    addr,
		Handler: r,
	}

	go s.processLogs()
	s.addLog("info", "Optimized API server started on "+addr)

	return s.httpServer.ListenAndServe()
}

func (s *ServerV2) Stop() {
	if s.httpServer != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		s.httpServer.Shutdown(ctx)
	}
}

func (s *ServerV2) processLogs() {
	for entry := range s.logsChan {
		s.logs = append(s.logs, entry)
		if len(s.logs) > 1000 {
			s.logs = s.logs[1:]
		}
	}
}

func (s *ServerV2) addLog(level, message string) {
	select {
	case s.logsChan <- LogEntry{
		Timestamp: time.Now(),
		Level:     level,
		Message:   message,
	}:
	default:
	}
}

func (s *ServerV2) getStatusV2(c *gin.Context) {
	stats := s.dbProxy.GetStats()
	uptime := time.Since(stats.StartTime).String()
	if !s.dbProxy.IsRunning() {
		uptime = "0s"
	}

	c.JSON(http.StatusOK, gin.H{
		"running": s.dbProxy.IsRunning(),
		"stats":   stats,
		"uptime":  uptime,
		"key_id":  s.keyManager.GetKeyID(),
	})
}

func (s *ServerV2) startProxyV2(c *gin.Context) {
	if s.dbProxy.IsRunning() {
		c.JSON(http.StatusOK, gin.H{"status": "already running"})
		return
	}

	if err := s.dbProxy.Start(); err != nil {
		s.addLog("error", "Failed to start proxy: "+err.Error())
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	s.addLog("info", "Optimized Proxy started successfully")
	c.JSON(http.StatusOK, gin.H{"status": "started"})
}

func (s *ServerV2) stopProxyV2(c *gin.Context) {
	if !s.dbProxy.IsRunning() {
		c.JSON(http.StatusOK, gin.H{"status": "already stopped"})
		return
	}

	s.dbProxy.Stop()
	s.addLog("info", "Proxy stopped")
	c.JSON(http.StatusOK, gin.H{"status": "stopped"})
}

func (s *ServerV2) getConfig(c *gin.Context) {
	c.JSON(http.StatusOK, s.cfg)
}

func (s *ServerV2) updateConfig(c *gin.Context) {
	var newCfg config.Config
	if err := c.ShouldBindJSON(&newCfg); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	if err := config.Save(&newCfg); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	s.dbProxy.UpdateConfig(&newCfg)
	s.cfg = &newCfg
	s.addLog("info", "Configuration updated")
	c.JSON(http.StatusOK, gin.H{"status": "updated"})
}

func (s *ServerV2) getMaskingRulesV2(c *gin.Context) {
	maskingEngine := s.dbProxy.GetPipeline().GetMaskingEngine()
	c.JSON(http.StatusOK, gin.H{"rules": maskingEngine.GetRules()})
}

func (s *ServerV2) testMasking(c *gin.Context) {
	var req struct {
		Text string `json:"text"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	maskingEngine := s.dbProxy.GetPipeline().GetMaskingEngine()
	result := maskingEngine.Mask(req.Text)
	counts := make(map[string]int)

	c.JSON(http.StatusOK, gin.H{
		"original":  req.Text,
		"masked":    result,
		"sensitive": counts,
	})
}

func (s *ServerV2) encryptText(c *gin.Context) {
	var req struct {
		Plaintext string `json:"plaintext"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	ciphertext, err := s.keyManager.Encrypt(req.Plaintext)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"plaintext":  req.Plaintext,
		"ciphertext": ciphertext,
	})
}

func (s *ServerV2) decryptText(c *gin.Context) {
	var req struct {
		Ciphertext string `json:"ciphertext"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	plaintext, err := s.keyManager.Decrypt(req.Ciphertext)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"ciphertext": req.Ciphertext,
		"plaintext":  plaintext,
	})
}

func (s *ServerV2) getPerformanceStats(c *gin.Context) {
	proxyStats := s.dbProxy.GetStats()
	cryptoStats := s.keyManager.GetCryptoStats()
	maskingStats := s.dbProxy.GetPipeline().GetMaskingEngine().GetStats()
	pipelineStats := s.dbProxy.GetPipeline().GetStats()

	c.JSON(http.StatusOK, PerformanceStats{
		ProxyStats:   proxyStats,
		CryptoStats:  cryptoStats,
		MaskingStats: maskingStats,
		PipelineStats: pipelineStats,
		CacheHitRates: map[string]float64{
			"crypto":  s.keyManager.GetCacheHitRate(),
			"masking": s.dbProxy.GetPipeline().GetMaskingEngine().GetCacheHitRate(),
		},
	})
}

func (s *ServerV2) runBenchmark(c *gin.Context) {
	var req BenchmarkRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	if req.SQLCount <= 0 {
		req.SQLCount = 1000
	}
	if req.Concurrent <= 0 {
		req.Concurrent = 10
	}
	if req.SQLTemplate == "" {
		req.SQLTemplate = "SELECT * FROM users WHERE phone = '13812345678' AND email = 'test@example.com'"
	}

	result := s.executeBenchmark(req)
	c.JSON(http.StatusOK, result)
}

func (s *ServerV2) executeBenchmark(req BenchmarkRequest) *BenchmarkResult {
	pipeline := s.dbProxy.GetPipeline()
	maskingEngine := pipeline.GetMaskingEngine()

	var wg := sync.WaitGroup{}
	var successCount, failedCount int64
	var totalLatency, minLatency, maxLatency int64
	var maskingHits int64

	startTime := time.Now()
	semaphore := make(chan struct{}, req.Concurrent)
	minLatency = 1<<63 - 1

	for i := 0; i < req.SQLCount; i++ {
		wg.Add(1)
		semaphore <- struct{}{}

		go func() {
			defer wg.Done()
			defer func() { <-semaphore }()

			sql := req.SQLTemplate
			start := time.Now()

			result := pipeline.ProcessSQLSync(sql, true)

			latency := time.Since(start).Nanoseconds()

			if result.Error != nil {
				atomic.AddInt64(&failedCount, 1)
				return
			}

			atomic.AddInt64(&successCount, 1)
			atomic.AddInt64(&totalLatency, latency)

			if result.Masked {
				atomic.AddInt64(&maskingHits, 1)
			}

			for {
				oldMin := atomic.LoadInt64(&minLatency)
				if latency >= oldMin {
					break
				}
				if atomic.CompareAndSwapInt64(&minLatency, oldMin, latency) {
					break
				}
			}

			for {
				oldMax := atomic.LoadInt64(&maxLatency)
				if latency <= oldMax {
					break
				}
				if atomic.CompareAndSwapInt64(&maxLatency, oldMax, latency) {
					break
				}
			}
		}()
	}

	wg.Wait()
	totalTime := time.Since(startTime)

	avgLatency := int64(0)
	if successCount > 0 {
		avgLatency = totalLatency / successCount
	}

	qps := float64(successCount) / totalTime.Seconds()

	return &BenchmarkResult{
		TotalRequests: int64(req.SQLCount),
		SuccessCount:  successCount,
		FailedCount:   failedCount,
		TotalTime:     totalTime,
		AvgLatency:    time.Duration(avgLatency),
		MinLatency:    time.Duration(minLatency),
		MaxLatency:    time.Duration(maxLatency),
		QPS:           qps,
		MaskingHits:   maskingHits,
		CacheHitRate:  maskingEngine.GetCacheHitRate(),
	}
}

func (s *ServerV2) benchmarkSQL(c *gin.Context) {
	var req struct {
		SQL string `json:"sql"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	pipeline := s.dbProxy.GetPipeline()

	start := time.Now()
	result := pipeline.ProcessSQLSync(req.SQL, true)
	latency := time.Since(start)

	c.JSON(http.StatusOK, gin.H{
		"original":   req.SQL,
		"processed":  result.ProcessedSQL,
		"masked":     result.Masked,
		"encrypted":  result.Encrypted,
		"latency_ms": float64(latency.Nanoseconds()) / 1000000.0,
		"latency_ns": latency.Nanoseconds(),
	})
}

func (s *ServerV2) getLogs(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"logs": s.logs})
}

func (s *ServerV2) getAccessPolicies(c *gin.Context) {
	policies := s.dbProxy.GetPolicyEngine().GetPolicies()
	c.JSON(http.StatusOK, gin.H{"policies": policies})
}

func (s *ServerV2) createAccessPolicy(c *gin.Context) {
	var policy accesscontrol.AccessPolicy
	if err := c.ShouldBindJSON(&policy); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	if policy.ID == "" {
		policy.ID = fmt.Sprintf("policy-%d", time.Now().UnixNano())
	}

	s.dbProxy.GetPolicyEngine().AddPolicy(&policy)
	s.addLog("info", "Created access policy: "+policy.Name)
	c.JSON(http.StatusOK, gin.H{"policy": policy})
}

func (s *ServerV2) updateAccessPolicy(c *gin.Context) {
	id := c.Param("id")
	var policy accesscontrol.AccessPolicy
	if err := c.ShouldBindJSON(&policy); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	policy.ID = id

	s.dbProxy.GetPolicyEngine().UpdatePolicy(&policy)
	s.addLog("info", "Updated access policy: "+policy.Name)
	c.JSON(http.StatusOK, gin.H{"policy": policy})
}

func (s *ServerV2) deleteAccessPolicy(c *gin.Context) {
	id := c.Param("id")
	s.dbProxy.GetPolicyEngine().DeletePolicy(id)
	s.addLog("info", "Deleted access policy: "+id)
	c.JSON(http.StatusOK, gin.H{"status": "deleted"})
}

func (s *ServerV2) testAccessPolicy(c *gin.Context) {
	var req struct {
		User     string   `json:"user"`
		IP       string   `json:"ip"`
		Database string   `json:"database"`
		SQL      string   `json:"sql"`
		Tables   []string `json:"tables"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	accessReq := &accesscontrol.AccessRequest{
		User:        req.User,
		IP:          req.IP,
		Database:    req.Database,
		SQL:         req.SQL,
		SQLType:     detectSQLType(req.SQL),
		Tables:      req.Tables,
		RequestTime: time.Now(),
	}

	decision := s.dbProxy.GetPolicyEngine().Evaluate(accessReq)
	c.JSON(http.StatusOK, gin.H{
		"allowed":     decision.Allowed,
		"action":      decision.Action,
		"policy_id":   decision.PolicyID,
		"policy_name": decision.PolicyName,
		"reason":      decision.Reason,
	})
}

func (s *ServerV2) getAuditLogs(c *gin.Context) {
	startTime, _ := time.Parse(time.RFC3339, c.Query("start_time"))
	endTime, _ := time.Parse(time.RFC3339, c.Query("end_time"))

	page, _ := strconv.Atoi(c.DefaultQuery("page", "1"))
	pageSize, _ := strconv.Atoi(c.DefaultQuery("page_size", "20"))

	params := &audit.LogSearchParams{
		StartTime: startTime,
		EndTime:   endTime,
		User:      c.Query("user"),
		IP:        c.Query("ip"),
		Database:  c.Query("database"),
		Action:    c.Query("action"),
		SQLType:   c.Query("sql_type"),
		Keyword:   c.Query("keyword"),
		Page:      page,
		PageSize:  pageSize,
	}

	if allowedStr := c.Query("allowed"); allowedStr != "" {
		allowed := allowedStr == "true"
		params.Allowed = &allowed
	}

	result := s.dbProxy.GetAuditLogger().Search(params)
	c.JSON(http.StatusOK, result)
}

func (s *ServerV2) getAuditReport(c *gin.Context) {
	startTime, _ := time.Parse(time.RFC3339, c.Query("start_time"))
	endTime, _ := time.Parse(time.RFC3339, c.Query("end_time"))

	if startTime.IsZero() {
		startTime = time.Now().AddDate(0, 0, -7)
	}
	if endTime.IsZero() {
		endTime = time.Now()
	}

	report := s.dbProxy.GetAuditLogger().GenerateComplianceReport(startTime, endTime)
	c.JSON(http.StatusOK, report)
}

func (s *ServerV2) exportAuditLogs(c *gin.Context) {
	startTime, _ := time.Parse(time.RFC3339, c.Query("start_time"))
	endTime, _ := time.Parse(time.RFC3339, c.Query("end_time"))

	if startTime.IsZero() {
		startTime = time.Now().AddDate(0, 0, -7)
	}
	if endTime.IsZero() {
		endTime = time.Now()
	}

	filename := fmt.Sprintf("./data/audit_export_%s.csv", time.Now().Format("20060102_150405"))
	os.MkdirAll("./data", 0755)

	if err := s.dbProxy.GetAuditLogger().ExportCSV(startTime, endTime, filename); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"filename": filepath.Base(filename),
		"path":     filename,
	})
}

func (s *ServerV2) downloadAuditFile(c *gin.Context) {
	filename := c.Param("filename")
	filepath := "./data/" + filename

	if _, err := os.Stat(filepath); os.IsNotExist(err) {
		c.JSON(http.StatusNotFound, gin.H{"error": "File not found"})
		return
	}

	c.FileAttachment(filepath, filename)
}

func detectSQLType(sql string) string {
	upperSQL := strings.ToUpper(strings.TrimSpace(sql))
	if strings.HasPrefix(upperSQL, "SELECT") {
		return "SELECT"
	}
	if strings.HasPrefix(upperSQL, "INSERT") {
		return "INSERT"
	}
	if strings.HasPrefix(upperSQL, "UPDATE") {
		return "UPDATE"
	}
	if strings.HasPrefix(upperSQL, "DELETE") {
		return "DELETE"
	}
	if strings.HasPrefix(upperSQL, "CREATE") {
		return "CREATE"
	}
	if strings.HasPrefix(upperSQL, "DROP") {
		return "DROP"
	}
	if strings.HasPrefix(upperSQL, "ALTER") {
		return "ALTER"
	}
	return "OTHER"
}
