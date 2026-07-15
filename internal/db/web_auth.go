package db

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
)

type BrowserSSOSession struct {
	ID        pgtype.UUID
	UserID    pgtype.UUID
	TokenHash string
	ExpiresAt pgtype.Timestamptz
	RevokedAt pgtype.Timestamptz
}

type CreateBrowserSSOSessionParams struct {
	UserID, ID            pgtype.UUID
	TokenHash             string
	IPHash, UserAgentHash *string
	ExpiresAt             time.Time
}

func (q *Queries) CreateBrowserSSOSession(ctx context.Context, arg CreateBrowserSSOSessionParams) error {
	_, err := q.db.Exec(ctx, `INSERT INTO browser_sso_sessions
        (id,user_id,token_hash,ip_hash,user_agent_hash,expires_at)
        VALUES ($1,$2,$3,$4,$5,$6)`, arg.ID, arg.UserID, arg.TokenHash, arg.IPHash, arg.UserAgentHash, arg.ExpiresAt)
	return err
}

func (q *Queries) GetBrowserSSOSessionByHash(ctx context.Context, hash string) (BrowserSSOSession, error) {
	row := q.db.QueryRow(ctx, `SELECT id,user_id,token_hash,expires_at,revoked_at
        FROM browser_sso_sessions WHERE token_hash=$1`, hash)
	var s BrowserSSOSession
	err := row.Scan(&s.ID, &s.UserID, &s.TokenHash, &s.ExpiresAt, &s.RevokedAt)
	return s, err
}

func (q *Queries) TouchBrowserSSOSession(ctx context.Context, id pgtype.UUID) error {
	_, err := q.db.Exec(ctx, `UPDATE browser_sso_sessions SET last_seen_at=now() WHERE id=$1 AND revoked_at IS NULL`, id)
	return err
}

func (q *Queries) RevokeBrowserSSOSessionByHash(ctx context.Context, hash string) error {
	_, err := q.db.Exec(ctx, `UPDATE browser_sso_sessions SET revoked_at=now() WHERE token_hash=$1 AND revoked_at IS NULL`, hash)
	return err
}

func (q *Queries) RevokeAllBrowserSSOSessions(ctx context.Context, userID pgtype.UUID) error {
	_, err := q.db.Exec(ctx, `UPDATE browser_sso_sessions SET revoked_at=now() WHERE user_id=$1 AND revoked_at IS NULL`, userID)
	return err
}

func (q *Queries) GetUserGlobalRoleIDs(ctx context.Context, userID pgtype.UUID) ([]int16, error) {
	rows, err := q.db.Query(ctx, `SELECT ugr.role_id FROM user_global_roles ugr
        JOIN roles r ON r.id=ugr.role_id
        WHERE ugr.user_id=$1 AND ugr.status='ACTIVE' ORDER BY ugr.role_id`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []int16
	for rows.Next() {
		var id int16
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		result = append(result, id)
	}
	return result, rows.Err()
}
