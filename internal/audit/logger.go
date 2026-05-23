package audit

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type AuditAction string

const (
	ActionSQLExecute AuditAction = "SQL_EXECUTE"
	ActionSQLError   AuditAction = "SQL_ERROR"
	ActionSQLDenied  AuditAction = "SQL_DENIED"
	ActionLogin      AuditAction = "LOGIN"
	ActionLogout     AuditAction = "LOGOUT"
	ActionPolicyHit  AuditAction = "POLICY_HIT"
)

type AuditLog struct {
	ID          string      `json:"id"`
	Timestamp   time.Time   `json:"timestamp"`
	Action      AuditAction `json:"action"`
	User        string      `json:"user"`
	IP          string      `json:"ip"`
	Database    string      `json:"database"`
	SQL         string      `json:"sql"`
	SQLType     string      `json:"sql_type"`
	Tables      []string    `json:"tables"`
	PolicyID    string      `json:"policy_id"`
	PolicyName  string      `json:"policy_name"`
	Allowed     bool        `json:"allowed"`
	Masked      bool        `json:"masked"`
	Encrypted   bool        `json:"encrypted"`
	RowCount    int64       `json:"row_count"`
	DurationMs  int64       `json:"duration_ms"`
	StatusCode  int         `json:"status_code"`
	ErrorMessage string     `json:"error_message"`
	ClientInfo  string      `json:"client_info"`
	TraceID     string      `json:"trace_id"`
}

type LogSearchParams struct {
	StartTime   time.Time `json:"start_time"`
	EndTime     time.Time `json:"end_time"`
	User        string    `json:"user"`
	IP          string    `json:"ip"`
	Database    string    `json:"database"`
	Action      string    `json:"action"`
	SQLType     string    `json:"sql_type"`
	Allowed     *bool     `json:"allowed"`
	Keyword     string    `json:"keyword"`
	Page        int       `json:"page"`
	PageSize    int       `json:"page_size"`
}

type LogSearchResult struct {
	Total   int64       `json:"total"`
	Page    int         `json:"page"`
	PageSize int        `json:"page_size"`
	Logs    []*AuditLog `json:"logs"`
}

type ComplianceReport struct {
	ReportID      string    `json:"report_id"`
	GeneratedAt   time.Time `json:"generated_at"`
	StartTime     time.Time `json:"start_time"`
	EndTime       time.Time `json:"end_time"`
	TotalRequests int64     `json:"total_requests"`
	DeniedCount   int64     `json:"denied_count"`
	UserCount     int64     `json:"user_count"`
	IPCount       int64     `json:"ip_count"`
	TopUsers      []string  `json:"top_users"`
	TopTables     []string  `json:"top_tables"`
	PolicyHits    map[string]int64 `json:"policy_hits"`
}

type AuditLogger struct {
	logs        []*AuditLog
	mu          sync.RWMutex
	maxLogs     int
	logDir      string
	persistChan chan *AuditLog
}

func NewAuditLogger(logDir string) *AuditLogger {
	if logDir == "" {
		logDir = "./data/audit"
	}
	os.MkdirAll(logDir, 0755)

	logger := &AuditLogger{
		logs:        make([]*AuditLog, 0, 10000),
		maxLogs:     100000,
		logDir:      logDir,
		persistChan: make(chan *AuditLog, 1000),
	}

	go logger.persistWorker()
	return logger
}

func (l *AuditLogger) Log(log *AuditLog) {
	log.ID = generateID()
	log.Timestamp = time.Now()

	l.mu.Lock()
	l.logs = append(l.logs, log)
	if len(l.logs) > l.maxLogs {
		l.logs = l.logs[1000:]
	}
	l.mu.Unlock()

	select {
	case l.persistChan <- log:
	default:
	}
}

func (l *AuditLogger) persistWorker() {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()

	buffer := make([]*AuditLog, 0, 100)

	for {
		select {
		case log := <-l.persistChan:
			buffer = append(buffer, log)
			if len(buffer) >= 100 {
				l.flushBuffer(buffer)
				buffer = buffer[:0]
			}
		case <-ticker.C:
			if len(buffer) > 0 {
				l.flushBuffer(buffer)
				buffer = buffer[:0]
			}
			l.rotateLogs()
		}
	}
}

func (l *AuditLogger) flushBuffer(logs []*AuditLog) {
	filename := filepath.Join(l.logDir, fmt.Sprintf("audit_%s.log", time.Now().Format("2006-01-02")))
	file, err := os.OpenFile(filename, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		return
	}
	defer file.Close()

	encoder := json.NewEncoder(file)
	for _, log := range logs {
		encoder.Encode(log)
	}
}

func (l *AuditLogger) rotateLogs() {
	files, _ := filepath.Glob(filepath.Join(l.logDir, "audit_*.log"))
	if len(files) > 30 {
		for i := 0; i < len(files)-30; i++ {
			os.Remove(files[i])
		}
	}
}

func (l *AuditLogger) Search(params *LogSearchParams) *LogSearchResult {
	l.mu.RLock()
	defer l.mu.RUnlock()

	results := make([]*AuditLog, 0)

	for _, log := range l.logs {
		if !params.StartTime.IsZero() && log.Timestamp.Before(params.StartTime) {
			continue
		}
		if !params.EndTime.IsZero() && log.Timestamp.After(params.EndTime) {
			continue
		}
		if params.User != "" && log.User != params.User {
			continue
		}
		if params.IP != "" && log.IP != params.IP {
			continue
		}
		if params.Database != "" && log.Database != params.Database {
			continue
		}
		if params.Action != "" && string(log.Action) != params.Action {
			continue
		}
		if params.SQLType != "" && log.SQLType != params.SQLType {
			continue
		}
		if params.Allowed != nil && log.Allowed != *params.Allowed {
			continue
		}
		if params.Keyword != "" && !containsKeyword(log, params.Keyword) {
			continue
		}
		results = append(results, log)
	}

	total := int64(len(results))

	if params.Page <= 0 {
		params.Page = 1
	}
	if params.PageSize <= 0 {
		params.PageSize = 20
	}

	start := (params.Page - 1) * params.PageSize
	end := start + params.PageSize

	if start >= len(results) {
		results = []*AuditLog{}
	} else if end > len(results) {
		results = results[start:]
	} else {
		results = results[start:end]
	}

	return &LogSearchResult{
		Total:    total,
		Page:     params.Page,
		PageSize: params.PageSize,
		Logs:     results,
	}
}

func containsKeyword(log *AuditLog, keyword string) bool {
	if contains(log.SQL, keyword) {
		return true
	}
	if contains(log.User, keyword) {
		return true
	}
	if contains(log.ErrorMessage, keyword) {
		return true
	}
	return false
}

func contains(s, substr string) bool {
	return len(s) >= len(substr) && (s == substr || len(s) > 0 && containsHelper(s, substr))
}

func containsHelper(s, substr string) bool {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}

func (l *AuditLogger) GenerateComplianceReport(startTime, endTime time.Time) *ComplianceReport {
	l.mu.RLock()
	defer l.mu.RUnlock()

	report := &ComplianceReport{
		ReportID:    generateID(),
		GeneratedAt: time.Now(),
		StartTime:   startTime,
		EndTime:     endTime,
		PolicyHits:  make(map[string]int64),
	}

	userSet := make(map[string]bool)
	ipSet := make(map[string]bool)
	tableCount := make(map[string]int64)
	userCount := make(map[string]int64)

	for _, log := range l.logs {
		if log.Timestamp.Before(startTime) || log.Timestamp.After(endTime) {
			continue
		}

		report.TotalRequests++
		if !log.Allowed {
			report.DeniedCount++
		}

		userSet[log.User] = true
		ipSet[log.IP] = true

		if log.PolicyID != "" {
			report.PolicyHits[log.PolicyName]++
		}

		for _, table := range log.Tables {
			tableCount[table]++
		}

		userCount[log.User]++
	}

	report.UserCount = int64(len(userSet))
	report.IPCount = int64(len(ipSet))
	report.TopUsers = getTopKeys(userCount, 10)
	report.TopTables = getTopKeys(tableCount, 10)

	return report
}

func (l *AuditLogger) ExportCSV(startTime, endTime time.Time, filename string) error {
	result := l.Search(&LogSearchParams{
		StartTime: startTime,
		EndTime:   endTime,
		PageSize:  100000,
	})

	file, err := os.Create(filename)
	if err != nil {
		return err
	}
	defer file.Close()

	writer := csv.NewWriter(file)
	defer writer.Flush()

	header := []string{
		"ID", "时间", "操作类型", "用户", "IP地址", "数据库",
		"SQL语句", "SQL类型", "涉及表", "策略ID", "策略名称",
		"是否允许", "是否脱敏", "是否加密", "执行时长(ms)", "状态码", "错误信息",
	}
	writer.Write(header)

	for _, log := range result.Logs {
		tables := ""
		for i, t := range log.Tables {
			if i > 0 {
				tables += ";"
			}
			tables += t
		}

		row := []string{
			log.ID,
			log.Timestamp.Format("2006-01-02 15:04:05"),
			string(log.Action),
			log.User,
			log.IP,
			log.Database,
			log.SQL,
			log.SQLType,
			tables,
			log.PolicyID,
			log.PolicyName,
			fmt.Sprintf("%v", log.Allowed),
			fmt.Sprintf("%v", log.Masked),
			fmt.Sprintf("%v", log.Encrypted),
			fmt.Sprintf("%d", log.DurationMs),
			fmt.Sprintf("%d", log.StatusCode),
			log.ErrorMessage,
		}
		writer.Write(row)
	}

	return nil
}

func generateID() string {
	return fmt.Sprintf("%d", time.Now().UnixNano())
}

func getTopKeys(counts map[string]int64, n int) []string {
	type kv struct {
		Key   string
		Count int64
	}
	var list []kv
	for k, v := range counts {
		list = append(list, kv{k, v})
	}
	for i := range list {
		for j := i + 1; j < len(list); j++ {
			if list[i].Count < list[j].Count {
				list[i], list[j] = list[j], list[i]
			}
		}
	}
	result := make([]string, 0, n)
	for i := 0; i < n && i < len(list); i++ {
		result = append(result, list[i].Key)
	}
	return result
}
