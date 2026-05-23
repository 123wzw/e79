package sqlparser

import (
	"regexp"
	"strings"
	"sync"
)

type SQLExtractor struct {
	extractRegex  *regexp.Regexp
	valueRegex    *regexp.Regexp
	stringRegex   *regexp.Regexp
	columnRegex   *regexp.Regexp
	cache         sync.Map
	cacheHitCount int64
	cacheMissCount int64
}

type SQLTokens struct {
	Columns   []string
	Values    []string
	Tables    []string
	HasSelect bool
	HasInsert bool
	HasUpdate bool
	HasDelete bool
	WhereCols []string
}

var (
	instance *SQLExtractor
	once     sync.Once
)

func GetExtractor() *SQLExtractor {
	once.Do(func() {
		instance = &SQLExtractor{
			extractRegex: regexp.MustCompile(`(?i)SELECT\s+(.+?)\s+FROM|INSERT\s+INTO\s+(\w+)|UPDATE\s+(\w+)\s+SET|DELETE\s+FROM\s+(\w+)`),
			valueRegex:   regexp.MustCompile(`'([^']*)'|"([^"]*)"|VALUES\s*\(([^)]+)\)`),
			stringRegex:  regexp.MustCompile(`'([^']{4,})'`),
			columnRegex:  regexp.MustCompile(`(?i)(?:SELECT|UPDATE|WHERE)\s+([a-zA-Z_][a-zA-Z0-9_]*)(?:\s*[=,<>,]|\s+AS|\s*$)`),
		}
	})
	return instance
}

func (e *SQLExtractor) ExtractTokens(sql string) *SQLTokens {
	cacheKey := e.hashSQL(sql)
	if cached, ok := e.cache.Load(cacheKey); ok {
		return cached.(*SQLTokens)
	}

	tokens := e.parseSQL(sql)
	e.cache.Store(cacheKey, tokens)
	return tokens
}

func (e *SQLExtractor) hashSQL(sql string) string {
	if len(sql) > 100 {
		return sql[:50] + sql[len(sql)-50:]
	}
	return sql
}

func (e *SQLExtractor) parseSQL(sql string) *SQLTokens {
	tokens := &SQLTokens{
		Columns: make([]string, 0),
		Values:  make([]string, 0),
		Tables:  make([]string, 0),
	}

	upperSQL := strings.ToUpper(sql)

	tokens.HasSelect = strings.Contains(upperSQL, "SELECT")
	tokens.HasInsert = strings.Contains(upperSQL, "INSERT")
	tokens.HasUpdate = strings.Contains(upperSQL, "UPDATE")
	tokens.HasDelete = strings.Contains(upperSQL, "DELETE")

	tokens.extractTables(sql)
	tokens.extractColumns(sql)
	tokens.extractStringValues(sql)

	return tokens
}

func (t *SQLTokens) extractTables(sql string) {
	tablePattern := regexp.MustCompile(`(?i)(?:FROM|JOIN|INTO|UPDATE)\s+([a-zA-Z_][a-zA-Z0-9_]*)`)
	matches := tablePattern.FindAllStringSubmatch(sql, -1)

	seen := make(map[string]bool)
	for _, match := range matches {
		if len(match) > 1 && match[1] != "" {
			table := strings.ToLower(match[1])
			if !seen[table] {
				seen[table] = true
				t.Tables = append(t.Tables, match[1])
			}
		}
	}
}

func (t *SQLTokens) extractColumns(sql string) {
	selectPattern := regexp.MustCompile(`(?i)SELECT\s+(.+?)\s+FROM`)
	setPattern := regexp.MustCompile(`(?i)SET\s+(.+?)(?:\s+WHERE|$)`)
	wherePattern := regexp.MustCompile(`(?i)WHERE\s+(.+?)(?:\s+GROUP|\s+ORDER|\s+HAVING|$)`)

	if selectMatch := selectPattern.FindStringSubmatch(sql); len(selectMatch) > 1 {
		t.extractColumnNames(selectMatch[1])
	}

	if setMatch := setPattern.FindStringSubmatch(sql); len(setMatch) > 1 {
		t.extractColumnNames(setMatch[1])
	}

	if whereMatch := wherePattern.FindStringSubmatch(sql); len(whereMatch) > 1 {
		t.extractWhereColumns(whereMatch[1])
	}
}

func (t *SQLTokens) extractColumnNames(columnsStr string) {
	columnPattern := regexp.MustCompile(`([a-zA-Z_][a-zA-Z0-9_]*)\s*(?:,|AS|$)`)
	matches := columnPattern.FindAllStringSubmatch(columnsStr, -1)

	seen := make(map[string]bool)
	for _, match := range matches {
		if len(match) > 1 && match[1] != "" {
			col := strings.ToLower(match[1])
			if !seen[col] && !isKeyword(col) {
				seen[col] = true
				t.Columns = append(t.Columns, match[1])
			}
		}
	}
}

func (t *SQLTokens) extractWhereColumns(whereStr string) {
	colPattern := regexp.MustCompile(`([a-zA-Z_][a-zA-Z0-9_]*)\s*[=<>]`)
	matches := colPattern.FindAllStringSubmatch(whereStr, -1)

	seen := make(map[string]bool)
	for _, match := range matches {
		if len(match) > 1 && match[1] != "" {
			col := strings.ToLower(match[1])
			if !seen[col] && !isKeyword(col) {
				seen[col] = true
				t.WhereCols = append(t.WhereCols, match[1])
			}
		}
	}
}

func (t *SQLTokens) extractStringValues(sql string) {
	valuePattern := regexp.MustCompile(`'([^']{3,})'`)
	matches := valuePattern.FindAllStringSubmatch(sql, -1)

	seen := make(map[string]bool)
	for _, match := range matches {
		if len(match) > 1 && match[1] != "" {
			if !seen[match[1]] {
				seen[match[1]] = true
				t.Values = append(t.Values, match[1])
			}
		}
	}
}

func isKeyword(word string) bool {
	keywords := map[string]bool{
		"select": true, "from": true, "where": true, "and": true, "or": true,
		"insert": true, "update": true, "delete": true, "set": true, "into": true,
		"values": true, "join": true, "left": true, "right": true, "inner": true,
		"outer": true, "on": true, "group": true, "order": true, "by": true,
		"having": true, "limit": true, "offset": true, "as": true, "distinct": true,
		"count": true, "sum": true, "avg": true, "min": true, "max": true,
		"null": true, "is": true, "not": true, "in": true, "like": true,
		"between": true, "asc": true, "desc": true, "union": true, "all": true,
	}
	return keywords[strings.ToLower(word)]
}

func (e *SQLExtractor) ExtractSensitiveContent(sql string) []string {
	tokens := e.ExtractTokens(sql)
	return tokens.Values
}

func (e *SQLExtractor) MaskSQL(sql string, maskFunc func(string) string) string {
	result := sql
	stringValues := e.extractAllStrings(sql)

	for _, value := range stringValues {
		masked := maskFunc(value)
		if masked != value {
			result = strings.ReplaceAll(result, "'"+value+"'", "'"+masked+"'")
		}
	}

	return result
}

func (e *SQLExtractor) extractAllStrings(sql string) []string {
	pattern := regexp.MustCompile(`'([^']+)'`)
	matches := pattern.FindAllStringSubmatch(sql, -1)

	result := make([]string, 0, len(matches))
	seen := make(map[string]bool)

	for _, match := range matches {
		if len(match) > 1 {
			val := match[1]
			if !seen[val] {
				seen[val] = true
				result = append(result, val)
			}
		}
	}

	return result
}

func (e *SQLExtractor) ClearCache() {
	e.cache = sync.Map{}
}

func (e *SQLExtractor) GetCacheStats() (hit, miss int64) {
	return e.cacheHitCount, e.cacheMissCount
}
