package api

import (
	"context"
	"db-security-gateway/internal/config"
	"db-security-gateway/internal/crypto"
	"db-security-gateway/internal/masking"
	"db-security-gateway/internal/proxy"
	"fmt"
	"net/http"
	"time"

	"github.com/gin-contrib/cors"
	"github.com/gin-gonic/gin"
)

type Server struct {
	cfg        *config.Config
	dbProxy    *proxy.Proxy
	keyManager *crypto.KeyManager
	masking    *masking.Engine
	httpServer *http.Server
	logs       []LogEntry
	logsChan   chan LogEntry
}

type LogEntry struct {
	Timestamp time.Time `json:"timestamp"`
	Level     string    `json:"level"`
	Message   string    `json:"message"`
}

type StatusResponse struct {
	Running  bool              `json:"running"`
	Stats    *proxy.ProxyStats `json:"stats"`
	Uptime   string            `json:"uptime"`
	KeyID    string            `json:"key_id"`
}

func NewServer(cfg *config.Config, p *proxy.Proxy, km *crypto.KeyManager, me *masking.Engine) *Server {
	return &Server{
		cfg:        cfg,
		dbProxy:    p,
		keyManager: km,
		masking:    me,
		logs:       make([]LogEntry, 0, 1000),
		logsChan:   make(chan LogEntry, 100),
	}
}

func (s *Server) Start() error {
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
		api.GET("/status", s.getStatus)
		api.POST("/proxy/start", s.startProxy)
		api.POST("/proxy/stop", s.stopProxy)

		api.GET("/config", s.getConfig)
		api.PUT("/config", s.updateConfig)

		api.GET("/masking/rules", s.getMaskingRules)
		api.POST("/masking/rules", s.addMaskingRule)
		api.PUT("/masking/rules/:id", s.updateMaskingRule)
		api.DELETE("/masking/rules/:id", s.deleteMaskingRule)
		api.POST("/masking/test", s.testMasking)

		api.POST("/crypto/encrypt", s.encryptText)
		api.POST("/crypto/decrypt", s.decryptText)
		api.POST("/crypto/rotate-key", s.rotateKey)

		api.GET("/logs", s.getLogs)
	}

	addr := fmt.Sprintf("%s:%d", s.cfg.API.Addr, s.cfg.API.Port)
	s.httpServer = &http.Server{
		Addr:    addr,
		Handler: r,
	}

	go s.processLogs()
	s.addLog("info", "API server started on "+addr)

	return s.httpServer.ListenAndServe()
}

func (s *Server) Stop() {
	if s.httpServer != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		s.httpServer.Shutdown(ctx)
	}
}

func (s *Server) processLogs() {
	for entry := range s.logsChan {
		s.logs = append(s.logs, entry)
		if len(s.logs) > 1000 {
			s.logs = s.logs[1:]
		}
	}
}

func (s *Server) addLog(level, message string) {
	select {
	case s.logsChan <- LogEntry{
		Timestamp: time.Now(),
		Level:     level,
		Message:   message,
	}:
	default:
	}
}

func (s *Server) getStatus(c *gin.Context) {
	stats := s.dbProxy.GetStats()
	uptime := time.Since(stats.StartTime).String()
	if !s.dbProxy.IsRunning() {
		uptime = "0s"
	}

	c.JSON(http.StatusOK, StatusResponse{
		Running: s.dbProxy.IsRunning(),
		Stats:   stats,
		Uptime:  uptime,
		KeyID:   s.keyManager.GetKeyID(),
	})
}

func (s *Server) startProxy(c *gin.Context) {
	if s.dbProxy.IsRunning() {
		c.JSON(http.StatusOK, gin.H{"status": "already running"})
		return
	}

	if err := s.dbProxy.Start(); err != nil {
		s.addLog("error", "Failed to start proxy: "+err.Error())
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	s.addLog("info", "Proxy started successfully")
	c.JSON(http.StatusOK, gin.H{"status": "started"})
}

func (s *Server) stopProxy(c *gin.Context) {
	if !s.dbProxy.IsRunning() {
		c.JSON(http.StatusOK, gin.H{"status": "already stopped"})
		return
	}

	s.dbProxy.Stop()
	s.addLog("info", "Proxy stopped")
	c.JSON(http.StatusOK, gin.H{"status": "stopped"})
}

func (s *Server) getConfig(c *gin.Context) {
	c.JSON(http.StatusOK, s.cfg)
}

func (s *Server) updateConfig(c *gin.Context) {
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

func (s *Server) getMaskingRules(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"rules": s.masking.GetRules()})
}

func (s *Server) addMaskingRule(c *gin.Context) {
	var rule masking.MaskingRule
	if err := c.ShouldBindJSON(&rule); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	if err := s.masking.AddRule(&rule); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	s.addLog("info", "Added masking rule: "+rule.Name)
	c.JSON(http.StatusCreated, gin.H{"status": "added", "rule": rule})
}

func (s *Server) updateMaskingRule(c *gin.Context) {
	ruleID := c.Param("id")

	var req struct {
		Pattern     string `json:"pattern"`
		Replacement string `json:"replacement"`
		Enabled     bool   `json:"enabled"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	if err := s.masking.UpdateRule(ruleID, req.Pattern, req.Replacement, req.Enabled); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "rule not found"})
		return
	}

	s.addLog("info", "Updated masking rule: "+ruleID)
	c.JSON(http.StatusOK, gin.H{"status": "updated"})
}

func (s *Server) deleteMaskingRule(c *gin.Context) {
	ruleID := c.Param("id")
	s.masking.RemoveRule(ruleID)
	s.addLog("info", "Deleted masking rule: "+ruleID)
	c.JSON(http.StatusOK, gin.H{"status": "deleted"})
}

func (s *Server) testMasking(c *gin.Context) {
	var req struct {
		Text string `json:"text"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	result := s.masking.Mask(req.Text)
	counts := s.masking.SensitiveCount(req.Text)

	c.JSON(http.StatusOK, gin.H{
		"original":  req.Text,
		"masked":    result,
		"sensitive": counts,
	})
}

func (s *Server) encryptText(c *gin.Context) {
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

func (s *Server) decryptText(c *gin.Context) {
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

func (s *Server) rotateKey(c *gin.Context) {
	if err := s.keyManager.RotateKey(); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	s.addLog("info", "Encryption key rotated")
	c.JSON(http.StatusOK, gin.H{
		"status": "rotated",
		"key_id": s.keyManager.GetKeyID(),
	})
}

func (s *Server) getLogs(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"logs": s.logs})
}
