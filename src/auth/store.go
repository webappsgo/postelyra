package auth

import (
	"context"
	"database/sql"
)

func (s *Service) readUserRow(ctx context.Context, statement string, args []any, dest ...any) error {
	return s.db.ReadUsersRow(ctx, statement, args, dest...)
}

func (s *Service) readServerRow(ctx context.Context, statement string, args []any, dest ...any) error {
	return s.db.ReadServerRow(ctx, statement, args, dest...)
}

func (s *Service) readUserRows(ctx context.Context, statement string, args []any, consume func(*sql.Rows) error) error {
	return s.db.ReadUsersRows(ctx, statement, args, consume)
}

func (s *Service) writeUser(ctx context.Context, statement string, args ...any) (sql.Result, error) {
	return s.db.WriteUsersExec(ctx, statement, args...)
}

func (s *Service) writeServer(ctx context.Context, statement string, args ...any) (sql.Result, error) {
	return s.db.WriteServerExec(ctx, statement, args...)
}

func (s *Service) readSessionRow(ctx context.Context, table, statement string, args []any, dest ...any) error {
	if table == "user_sessions" {
		return s.readUserRow(ctx, statement, args, dest...)
	}
	return s.readServerRow(ctx, statement, args, dest...)
}

func (s *Service) writeSession(ctx context.Context, table, statement string, args ...any) (sql.Result, error) {
	if table == "user_sessions" {
		return s.writeUser(ctx, statement, args...)
	}
	return s.writeServer(ctx, statement, args...)
}
