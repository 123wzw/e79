package proxy

import (
	"db-security-gateway/internal/accesscontrol"
	"db-security-gateway/internal/audit"
	"db-security-gateway/internal/config"
	"db-security-gateway/internal/crypto"
	"db-security-gateway/internal/pipeline"
	"db-security-gateway/internal/sqlparser"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	log "github.com/sirupsen/logrus"
)

type ProxyOptimized struct {
	cfg           *config.Config
	keyManager    *crypto.KeyManager
	pipeline      *pipeline.Pipeline
	sqlParser     *sqlparser.SQLExtractor
	policyEngine  *accesscontrol.PolicyEngine
	auditLogger   *audit.AuditLogger
	listener      net.Listener
	running       bool
	stats         *ProxyStatsV2
	mu            sync.RWMutex
	connPool      *connectionPool
}

type ProxyStatsV2 struct {
	Connections     int64
	Queries         int64
	Encryptions     int64
	Maskings        int64
	AvgProcessTime  int64
	TotalBytesIn    int64
	TotalBytesOut   int64
	StartTime       time.Time
}

type connectionPool struct {
	pool    chan net.Conn
	maxSize int
	mu      sync.Mutex
}

func newConnectionPool(maxSize int) *connectionPool {
	return &connectionPool{
		pool:    make(chan net.Conn, maxSize),
		maxSize: maxSize,
	}
}

func (cp *connectionPool) Get() (net.Conn, bool) {
	select {
	case conn := <-cp.pool:
		return conn, true
	default:
		return nil, false
	}
}

func (cp *connectionPool) Put(conn net.Conn) {
	select {
	case cp.pool <- conn:
	default:
		conn.Close()
	}
}

func NewProxyOptimized(cfg *config.Config, km *crypto.KeyManager) *ProxyOptimized {
	policyEngine := accesscontrol.NewPolicyEngine()
	policyEngine.LoadDefaultPolicies()

	p := &ProxyOptimized{
		cfg:          cfg,
		keyManager:   km,
		pipeline:     pipeline.NewPipeline(km),
		sqlParser:    sqlparser.GetExtractor(),
		policyEngine: policyEngine,
		auditLogger:  audit.NewAuditLogger("./data/audit"),
		stats: &ProxyStatsV2{
			StartTime: time.Now(),
		},
		connPool: newConnectionPool(100),
	}
	return p
}

func (p *ProxyOptimized) GetPolicyEngine() *accesscontrol.PolicyEngine {
	return p.policyEngine
}

func (p *ProxyOptimized) GetAuditLogger() *audit.AuditLogger {
	return p.auditLogger
}

func (p *ProxyOptimized) Start() error {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.running {
		return fmt.Errorf("proxy already running")
	}

	addr := fmt.Sprintf("%s:%d", p.cfg.Proxy.ListenAddr, p.cfg.Proxy.ListenPort)
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("failed to start proxy: %w", err)
	}

	p.listener = listener
	p.running = true
	p.stats.StartTime = time.Now()

	log.Infof("Optimized Proxy started on %s, forwarding to %s:%d",
		addr, p.cfg.Database.Host, p.cfg.Database.Port)

	go p.acceptLoopOptimized()
	return nil
}

func (p *ProxyOptimized) Stop() {
	p.mu.Lock()
	defer p.mu.Unlock()

	if !p.running {
		return
	}

	p.running = false
	if p.listener != nil {
		p.listener.Close()
	}

	log.Info("Optimized Proxy stopped")
}

func (p *ProxyOptimized) IsRunning() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.running
}

func (p *ProxyOptimized) GetStats() *ProxyStatsV2 {
	return &ProxyStatsV2{
		Connections:    atomic.LoadInt64(&p.stats.Connections),
		Queries:        atomic.LoadInt64(&p.stats.Queries),
		Encryptions:    atomic.LoadInt64(&p.stats.Encryptions),
		Maskings:       atomic.LoadInt64(&p.stats.Maskings),
		AvgProcessTime: atomic.LoadInt64(&p.stats.AvgProcessTime),
		TotalBytesIn:   atomic.LoadInt64(&p.stats.TotalBytesIn),
		TotalBytesOut:  atomic.LoadInt64(&p.stats.TotalBytesOut),
		StartTime:      p.stats.StartTime,
	}
}

func (p *ProxyOptimized) acceptLoopOptimized() {
	for {
		clientConn, err := p.listener.Accept()
		if err != nil {
			p.mu.RLock()
			running := p.running
			p.mu.RUnlock()

			if !running {
				return
			}
			log.Errorf("Accept error: %v", err)
			continue
		}

		atomic.AddInt64(&p.stats.Connections, 1)
		go p.handleConnectionOptimized(clientConn)
	}
}

func (p *ProxyOptimized) handleConnectionOptimized(clientConn net.Conn) {
	defer clientConn.Close()

	clientIP := getClientIP(clientConn)
	connStartTime := time.Now()

	p.auditLogger.Log(&audit.AuditLog{
		Action:   audit.ActionLogin,
		IP:       clientIP,
		Database: p.cfg.Database.Database,
	})

	serverConn, err := p.getServerConnection()
	if err != nil {
		log.Errorf("Failed to connect to database: %v", err)
		p.auditLogger.Log(&audit.AuditLog{
			Action:       audit.ActionSQLError,
			IP:           clientIP,
			Database:     p.cfg.Database.Database,
			ErrorMessage: err.Error(),
		})
		return
	}
	defer func() {
		p.connPool.Put(serverConn)
		p.auditLogger.Log(&audit.AuditLog{
			Action:   audit.ActionLogout,
			IP:       clientIP,
			Database: p.cfg.Database.Database,
		})
	}()

	connID := fmt.Sprintf("%d", time.Now().UnixNano())
	log.Infof("New optimized connection %s from %s", connID, clientConn.RemoteAddr())

	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		p.copyWithProcessing(clientConn, serverConn, true, clientIP)
	}()

	go func() {
		defer wg.Done()
		p.copyWithProcessing(serverConn, clientConn, false, clientIP)
	}()

	wg.Wait()
	log.Infof("Connection %s closed, duration: %v", connID, time.Since(connStartTime))
}

func getClientIP(conn net.Conn) string {
	addr := conn.RemoteAddr().String()
	if colon := strings.LastIndex(addr, ":"); colon != -1 {
		return addr[:colon]
	}
	return addr
}

func (p *ProxyOptimized) getServerConnection() (net.Conn, error) {
	if conn, ok := p.connPool.Get(); ok {
		return conn, nil
	}

	targetAddr := fmt.Sprintf("%s:%d", p.cfg.Database.Host, p.cfg.Database.Port)
	return net.DialTimeout("tcp", targetAddr, 5*time.Second)
}

func (p *ProxyOptimized) copyWithProcessing(src, dst net.Conn, isClientToServer bool, clientIP string) {
	buf := make([]byte, 65535)

	for {
		n, err := src.Read(buf)
		if err != nil {
			if err != io.EOF {
				log.Debugf("Read error: %v", err)
			}
			return
		}

		data := buf[:n]
		atomic.AddInt64(&p.stats.TotalBytesIn, int64(n))

		startTime := time.Now()

		if isClientToServer {
			processedData := p.processClientDataOptimized(data, clientIP)
			atomic.AddInt64(&p.stats.Queries, 1)
			_, err = dst.Write(processedData)
		} else {
			processedData := p.processServerDataOptimized(data, clientIP)
			_, err = dst.Write(processedData)
		}

		processTime := time.Since(startTime).Nanoseconds()
		p.updateProcessTime(processTime)

		if err != nil {
			log.Debugf("Write error: %v", err)
			return
		}

		atomic.AddInt64(&p.stats.TotalBytesOut, int64(n))
	}
}

func (p *ProxyOptimized) processClientDataOptimized(data []byte, clientIP string) []byte {
	sql := string(data)
	tokens := p.sqlParser.ExtractTokens(sql)
	sqlType := detectSQLType(sql)

	accessReq := &accesscontrol.AccessRequest{
		User:        p.cfg.Database.Username,
		IP:          clientIP,
		Database:    p.cfg.Database.Database,
		SQL:         sql,
		SQLType:     sqlType,
		Tables:      tokens.Tables,
		RequestTime: time.Now(),
	}

	decision := p.policyEngine.Evaluate(accessReq)

	auditLog := &audit.AuditLog{
		Action:     audit.ActionSQLExecute,
		User:       p.cfg.Database.Username,
		IP:         clientIP,
		Database:   p.cfg.Database.Database,
		SQL:        sql,
		SQLType:    sqlType,
		Tables:     tokens.Tables,
		PolicyID:   decision.PolicyID,
		PolicyName: decision.PolicyName,
		Allowed:    decision.Allowed,
	}

	if !decision.Allowed {
		auditLog.Action = audit.ActionSQLDenied
		auditLog.ErrorMessage = decision.Reason
		auditLog.StatusCode = 403
		p.auditLogger.Log(auditLog)
		deniedMsg := fmt.Sprintf("-- Access denied: %s\n", decision.Reason)
		return []byte(deniedMsg)
	}

	if decision.Action == accesscontrol.ActionMaskOnly {
		if !p.cfg.Security.EnableMasking {
			p.auditLogger.Log(auditLog)
			return data
		}
		result := p.pipeline.ProcessSQLSync(sql, true)
		auditLog.Masked = result.Masked
		auditLog.DurationMs = time.Since(time.Now()).Milliseconds()
		p.auditLogger.Log(auditLog)
		if result.Masked {
			atomic.AddInt64(&p.stats.Maskings, 1)
			return []byte(result.ProcessedSQL)
		}
		return data
	}

	result := p.pipeline.ProcessSQLSync(sql, true)
	auditLog.Masked = result.Masked
	auditLog.DurationMs = time.Since(time.Now()).Milliseconds()

	if result.Masked {
		atomic.AddInt64(&p.stats.Maskings, 1)
	}

	if p.cfg.Security.EnableEncryption && len(p.cfg.Security.EncryptionFields) > 0 {
		auditLog.Encrypted = true
		atomic.AddInt64(&p.stats.Encryptions, 1)
	}

	p.auditLogger.Log(auditLog)

	if result.Masked {
		return []byte(result.ProcessedSQL)
	}

	return data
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

func (p *ProxyOptimized) processServerDataOptimized(data []byte, clientIP string) []byte {
	if !p.cfg.Security.EnableMasking {
		return data
	}

	strData := string(data)
	masked := p.pipeline.GetMaskingEngine().MaskSQL(strData)

	if masked != strData {
		atomic.AddInt64(&p.stats.Maskings, 1)
		return []byte(masked)
	}

	return data
}

func (p *ProxyOptimized) updateProcessTime(processTimeNs int64) {
	for {
		oldAvg := atomic.LoadInt64(&p.stats.AvgProcessTime)
		oldCount := atomic.LoadInt64(&p.stats.Queries)
		if oldCount == 0 {
			atomic.StoreInt64(&p.stats.AvgProcessTime, processTimeNs)
			return
		}
		newCount := oldCount + 1
		newAvg := (oldAvg*oldCount + processTimeNs) / newCount

		if atomic.CompareAndSwapInt64(&p.stats.AvgProcessTime, oldAvg, newAvg) {
			break
		}
	}
}

func (p *ProxyOptimized) GetPipeline() *pipeline.Pipeline {
	return p.pipeline
}

func (p *ProxyOptimized) UpdateConfig(cfg *config.Config) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.cfg = cfg
}
