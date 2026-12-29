package database

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	appmetrics "github.com/webappsgo/postelyra/src/server/metrics"
)

var (
	activeMetrics   atomic.Pointer[appmetrics.Metrics]
	metricsDriverID atomic.Uint64
)

// SetMetrics attaches query instrumentation to database handles opened by this process.
func SetMetrics(value *appmetrics.Metrics) {
	activeMetrics.Store(value)
}

type measuredDriver struct {
	base       driver.Driver
	driver     string
	tableNames map[string]string
}

func (d measuredDriver) Open(name string) (driver.Conn, error) {
	conn, err := d.base.Open(name)
	if err != nil {
		return nil, err
	}
	return wrapMeasuredConn(conn, d.driver, d.tableNames), nil
}

type measuredConnector struct {
	base       driver.Connector
	driver     string
	tableNames map[string]string
}

func (c measuredConnector) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.base.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return wrapMeasuredConn(conn, c.driver, c.tableNames), nil
}

func (c measuredConnector) Driver() driver.Driver {
	return measuredDriver{base: c.base.Driver(), driver: c.driver, tableNames: c.tableNames}
}

func wrapMeasuredConn(conn driver.Conn, driverName string, tableNames map[string]string) driver.Conn {
	wrapped := measuredConn{Conn: conn, driver: driverName, tableNames: tableNames}
	if beginner, ok := conn.(driver.ConnBeginTx); ok {
		return measuredConnWithTx{measuredConn: wrapped, beginner: beginner}
	}
	return wrapped
}

func openMeasuredConnector(driverName string, connector driver.Connector) *sql.DB {
	return openMeasuredConnectorWithTableNames(driverName, connector, remoteTableNames(driverName))
}

func openMeasuredConnectorWithTableNames(driverName string, connector driver.Connector, tableNames map[string]string) *sql.DB {
	return sql.OpenDB(measuredConnector{base: connector, driver: driverName, tableNames: tableNames})
}

type measuredConn struct {
	driver.Conn
	driver     string
	tableNames map[string]string
}

func (c measuredConn) Prepare(query string) (driver.Stmt, error) {
	query = rewriteTableNames(query, c.tableNames)
	stmt, err := c.Conn.Prepare(rewritePlaceholders(c.driver, query))
	if err != nil {
		return nil, err
	}
	return measuredStmt{Stmt: stmt, query: query, driver: c.driver}, nil
}

func (c measuredConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	execer, ok := c.Conn.(driver.ExecerContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	started := time.Now()
	query = rewritePlaceholders(c.driver, rewriteTableNames(query, c.tableNames))
	result, err := execer.ExecContext(ctx, query, nameNumberedArguments(c.driver, query, args))
	recordQuery(query, time.Since(started), err)
	return result, err
}

func (c measuredConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	queryer, ok := c.Conn.(driver.QueryerContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	started := time.Now()
	query = rewritePlaceholders(c.driver, rewriteTableNames(query, c.tableNames))
	rows, err := queryer.QueryContext(ctx, query, nameNumberedArguments(c.driver, query, args))
	recordQuery(query, time.Since(started), err)
	return rows, err
}

type measuredConnWithTx struct {
	measuredConn
	beginner driver.ConnBeginTx
}

func (c measuredConnWithTx) BeginTx(ctx context.Context, options driver.TxOptions) (driver.Tx, error) {
	return c.beginner.BeginTx(ctx, options)
}

type measuredStmt struct {
	driver.Stmt
	query  string
	driver string
}

func (s measuredStmt) ExecContext(ctx context.Context, args []driver.NamedValue) (driver.Result, error) {
	execer, ok := s.Stmt.(driver.StmtExecContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	started := time.Now()
	result, err := execer.ExecContext(ctx, nameNumberedArguments(s.driver, s.query, args))
	recordQuery(s.query, time.Since(started), err)
	return result, err
}

func (s measuredStmt) QueryContext(ctx context.Context, args []driver.NamedValue) (driver.Rows, error) {
	queryer, ok := s.Stmt.(driver.StmtQueryContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	started := time.Now()
	rows, err := queryer.QueryContext(ctx, nameNumberedArguments(s.driver, s.query, args))
	recordQuery(s.query, time.Since(started), err)
	return rows, err
}

func nameNumberedArguments(driverName, query string, args []driver.NamedValue) []driver.NamedValue {
	sqlServer := driverName == "sqlserver" || driverName == "mssql"
	sqliteMirror := (driverName == "sqlite" || driverName == "libsql" || driverName == "turso") && strings.Contains(query, "@p1")
	if (!sqlServer && !sqliteMirror) || len(args) == 0 {
		return args
	}
	values := append([]driver.NamedValue(nil), args...)
	for index := range values {
		if values[index].Name == "" {
			values[index].Name = fmt.Sprintf("p%d", values[index].Ordinal)
		}
	}
	return values
}

// rewritePlaceholders converts the application's portable question-mark
// placeholders to the SQL Server driver's positional parameter names.
func rewritePlaceholders(driverName, query string) string {
	if driverName != "sqlserver" || !strings.Contains(query, "?") {
		return query
	}
	var result strings.Builder
	result.Grow(len(query) + 8)
	parameter := 1
	var quote byte
	bracketed, lineComment, blockComment := false, false, false
	for i := 0; i < len(query); i++ {
		ch := query[i]
		if lineComment {
			result.WriteByte(ch)
			if ch == '\n' {
				lineComment = false
			}
			continue
		}
		if blockComment {
			result.WriteByte(ch)
			if ch == '*' && i+1 < len(query) && query[i+1] == '/' {
				result.WriteByte(query[i+1])
				i++
				blockComment = false
			}
			continue
		}
		if bracketed {
			result.WriteByte(ch)
			if ch == ']' {
				if i+1 < len(query) && query[i+1] == ']' {
					result.WriteByte(query[i+1])
					i++
				} else {
					bracketed = false
				}
			}
			continue
		}
		if quote != 0 {
			result.WriteByte(ch)
			if ch == quote {
				if i+1 < len(query) && query[i+1] == quote {
					result.WriteByte(query[i+1])
					i++
				} else {
					quote = 0
				}
			}
			continue
		}
		switch ch {
		case '\'', '"':
			quote = ch
			result.WriteByte(ch)
		case '[':
			bracketed = true
			result.WriteByte(ch)
		case '-':
			result.WriteByte(ch)
			if i+1 < len(query) && query[i+1] == '-' {
				result.WriteByte(query[i+1])
				i++
				lineComment = true
			}
		case '/':
			result.WriteByte(ch)
			if i+1 < len(query) && query[i+1] == '*' {
				result.WriteByte(query[i+1])
				i++
				blockComment = true
			}
		case '?':
			fmt.Fprintf(&result, "@p%d", parameter)
			parameter++
		default:
			result.WriteByte(ch)
		}
	}
	return result.String()
}

func recordQuery(query string, duration time.Duration, err error) {
	if metrics := activeMetrics.Load(); metrics != nil {
		operation, table := sqlMetricLabels(query)
		metrics.RecordDBQuery(operation, table, duration, err)
	}
}

func sqlMetricLabels(query string) (operation, table string) {
	parts := strings.Fields(strings.TrimSpace(query))
	if len(parts) == 0 {
		return "unknown", "unknown"
	}
	operation = strings.ToLower(parts[0])
	keyword := ""
	switch operation {
	case "select", "delete":
		keyword = "FROM"
	case "insert", "replace":
		keyword = "INTO"
	case "update":
		if len(parts) > 1 {
			return operation, cleanSQLMetricIdentifier(parts[1])
		}
	case "with":
		return "select", "unknown"
	default:
		return operation, "unknown"
	}
	if keyword != "" {
		for index, part := range parts {
			if strings.EqualFold(part, keyword) && index+1 < len(parts) {
				return operation, cleanSQLMetricIdentifier(parts[index+1])
			}
		}
	}
	return operation, "unknown"
}

func cleanSQLMetricIdentifier(value string) string {
	if opening := strings.IndexByte(value, '('); opening >= 0 {
		value = value[:opening]
	}
	value = strings.Trim(value, "`\"[]()")
	if dot := strings.LastIndexByte(value, '.'); dot >= 0 {
		value = value[dot+1:]
	}
	return value
}

func openMeasuredDB(driverName, dsn string) (*sql.DB, error) {
	return openMeasuredDBWithTableNames(driverName, dsn, remoteTableNames(driverName))
}

func openMeasuredDBWithTableNames(driverName, dsn string, tableNames map[string]string) (*sql.DB, error) {
	base, err := sql.Open(driverName, dsn)
	if err != nil {
		return nil, err
	}
	baseDriver := base.Driver()
	if err := base.Close(); err != nil {
		return nil, fmt.Errorf("close unconnected database driver handle: %w", err)
	}
	name := fmt.Sprintf("postelyra-measured-%s-%d", driverName, metricsDriverID.Add(1))
	sql.Register(name, measuredDriver{base: baseDriver, driver: driverName, tableNames: tableNames})
	return sql.Open(name, dsn)
}
