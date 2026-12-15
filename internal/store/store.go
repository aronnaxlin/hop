// Package store keeps hop's agents, short links and tunnels in SQLite.
package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	_ "modernc.org/sqlite"
)

var (
	ErrNotFound = errors.New("not found")
	ErrExists   = errors.New("already exists")
)

const schema = `
CREATE TABLE IF NOT EXISTS agents(
  name       TEXT PRIMARY KEY,
  token_hash TEXT NOT NULL UNIQUE,
  admin      INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS links(
  code       TEXT PRIMARY KEY,
  url        TEXT NOT NULL,
  owner      TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,      -- 0: never
  max_visits INTEGER NOT NULL,      -- 0: no cap
  visits     INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS tunnels(
  run_id     TEXT NOT NULL,
  name       TEXT NOT NULL,
  owner      TEXT NOT NULL,
  local      TEXT NOT NULL,
  protected  INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  closed_at  INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY(run_id, name)
);
CREATE INDEX IF NOT EXISTS tunnels_run ON tunnels(run_id);
`

type Store struct{ db *sql.DB }

func Open(path string) (*Store, error) {
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("schema: %w", err)
	}
	return &Store{db: db}, nil
}

func (s *Store) Close() error { return s.db.Close() }

func hash(token string) string {
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:])
}

// NewToken is a random secret for an agent.
func NewToken() string {
	b := make([]byte, 24)
	rand.Read(b)
	return "hop_" + base64.RawURLEncoding.EncodeToString(b)
}

// AddAgent registers an agent and gives its token, which only this returns.
func (s *Store) AddAgent(ctx context.Context, name string, admin bool, now time.Time) (string, error) {
	token := NewToken()
	_, err := s.db.ExecContext(ctx, `INSERT INTO agents(name,token_hash,admin,created_at) VALUES(?,?,?,?)`, name, hash(token), admin, now.Unix())
	if err != nil {
		var n int
		if s.db.QueryRowContext(ctx, `SELECT count(*) FROM agents WHERE name=?`, name).Scan(&n) == nil && n > 0 {
			return "", ErrExists
		}
		return "", err
	}
	return token, nil
}

func (s *Store) RemoveAgent(ctx context.Context, name string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM agents WHERE name=?`, name)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

type Agent struct {
	Name    string    `json:"name"`
	Admin   bool      `json:"admin"`
	Created time.Time `json:"created"`
}

func (s *Store) Agents(ctx context.Context) ([]Agent, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT name, admin, created_at FROM agents ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Agent
	for rows.Next() {
		var a Agent
		var at int64
		if err := rows.Scan(&a.Name, &a.Admin, &at); err != nil {
			return nil, err
		}
		a.Created = time.Unix(at, 0)
		out = append(out, a)
	}
	return out, rows.Err()
}

// AgentByToken is whose token it is.
func (s *Store) AgentByToken(ctx context.Context, token string) (Agent, error) {
	var a Agent
	if token == "" {
		return a, ErrNotFound
	}
	var at int64
	err := s.db.QueryRowContext(ctx, `SELECT name, admin, created_at FROM agents WHERE token_hash=?`, hash(token)).Scan(&a.Name, &a.Admin, &at)
	if errors.Is(err, sql.ErrNoRows) {
		return a, ErrNotFound
	}
	a.Created = time.Unix(at, 0)
	return a, err
}

type Link struct {
	Code      string    `json:"code"`
	URL       string    `json:"url"`
	Owner     string    `json:"owner"`
	Created   time.Time `json:"created"`
	Expires   time.Time `json:"expires,omitzero"`
	MaxVisits int       `json:"max_visits,omitempty"`
	Visits    int       `json:"visits"`
}

func unixOrZero(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.Unix()
}

func timeOrZero(u int64) time.Time {
	if u == 0 {
		return time.Time{}
	}
	return time.Unix(u, 0)
}

func (s *Store) AddLink(ctx context.Context, l Link) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO links(code,url,owner,created_at,expires_at,max_visits) VALUES(?,?,?,?,?,?)`,
		l.Code, l.URL, l.Owner, l.Created.Unix(), unixOrZero(l.Expires), l.MaxVisits)
	if err != nil {
		var n int
		if s.db.QueryRowContext(ctx, `SELECT count(*) FROM links WHERE code=?`, l.Code).Scan(&n) == nil && n > 0 {
			return ErrExists
		}
	}
	return err
}

// Visit counts a visit to a live link and gives where it goes.
func (s *Store) Visit(ctx context.Context, code string, now time.Time) (string, error) {
	var url string
	err := s.db.QueryRowContext(ctx, `
UPDATE links SET visits = visits + 1
WHERE code=? AND (expires_at=0 OR expires_at>?) AND (max_visits=0 OR visits<max_visits)
RETURNING url`, code, now.Unix()).Scan(&url)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return url, err
}

func (s *Store) Links(ctx context.Context, owner string) ([]Link, error) {
	q := `SELECT code,url,owner,created_at,expires_at,max_visits,visits FROM links`
	var args []any
	if owner != "" {
		q += ` WHERE owner=?`
		args = append(args, owner)
	}
	rows, err := s.db.QueryContext(ctx, q+` ORDER BY created_at DESC`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Link
	for rows.Next() {
		var l Link
		var created, expires int64
		if err := rows.Scan(&l.Code, &l.URL, &l.Owner, &created, &expires, &l.MaxVisits, &l.Visits); err != nil {
			return nil, err
		}
		l.Created, l.Expires = time.Unix(created, 0), timeOrZero(expires)
		out = append(out, l)
	}
	return out, rows.Err()
}

// RemoveLink deletes a link; owner "" may delete any.
func (s *Store) RemoveLink(ctx context.Context, code, owner string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM links WHERE code=? AND (?='' OR owner=?)`, code, owner, owner)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

type Tunnel struct {
	RunID     string    `json:"-"`
	Name      string    `json:"name"`
	Owner     string    `json:"owner"`
	Local     string    `json:"local"`
	Protected bool      `json:"protected"`
	Created   time.Time `json:"created"`
	Expires   time.Time `json:"expires"`
	Closed    time.Time `json:"closed,omitzero"`
}

func (s *Store) OpenTunnel(ctx context.Context, t Tunnel) error {
	_, err := s.db.ExecContext(ctx, `
INSERT INTO tunnels(run_id,name,owner,local,protected,created_at,expires_at) VALUES(?,?,?,?,?,?,?)
ON CONFLICT(run_id,name) DO UPDATE SET owner=excluded.owner, local=excluded.local, protected=excluded.protected,
  expires_at=min(tunnels.expires_at, excluded.expires_at), closed_at=0`,
		t.RunID, t.Name, t.Owner, t.Local, t.Protected, t.Created.Unix(), t.Expires.Unix())
	return err
}

// CloseTunnel marks the client's tunnel closed, as frps says it is.
func (s *Store) CloseTunnel(ctx context.Context, runID, name string, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE tunnels SET closed_at=? WHERE run_id=? AND name=? AND closed_at=0`, now.Unix(), runID, name)
	return err
}

// Expire ends a tunnel by name now: frps gets no more work connections for
// it. owner "" may end any.
func (s *Store) Expire(ctx context.Context, name, owner string, now time.Time) error {
	res, err := s.db.ExecContext(ctx, `
UPDATE tunnels SET expires_at=? WHERE name=? AND closed_at=0 AND expires_at>? AND (?='' OR owner=?)`,
		now.Unix(), name, now.Unix(), owner, owner)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// Live reports whether the client still has a tunnel that hasn't expired.
func (s *Store) Live(ctx context.Context, runID string, now time.Time) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx,
		`SELECT count(*) FROM tunnels WHERE run_id=? AND closed_at=0 AND expires_at>?`, runID, now.Unix()).Scan(&n)
	return n > 0, err
}

// LiveName reports whether a tunnel by that name is up and hasn't expired.
func (s *Store) LiveName(ctx context.Context, name string, now time.Time) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx,
		`SELECT count(*) FROM tunnels WHERE name=? AND closed_at=0 AND expires_at>?`, name, now.Unix()).Scan(&n)
	return n > 0, err
}

// Tunnels lists those not closed; owner "" lists everyone's.
func (s *Store) Tunnels(ctx context.Context, owner string, now time.Time) ([]Tunnel, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT run_id,name,owner,local,protected,created_at,expires_at FROM tunnels
WHERE closed_at=0 AND expires_at>? AND (?='' OR owner=?) ORDER BY created_at DESC`, now.Unix(), owner, owner)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Tunnel
	for rows.Next() {
		var t Tunnel
		var created, expires int64
		if err := rows.Scan(&t.RunID, &t.Name, &t.Owner, &t.Local, &t.Protected, &created, &expires); err != nil {
			return nil, err
		}
		t.Created, t.Expires = time.Unix(created, 0), time.Unix(expires, 0)
		out = append(out, t)
	}
	return out, rows.Err()
}

// Prune drops links and tunnels that ended before cutoff.
func (s *Store) Prune(ctx context.Context, cutoff time.Time) error {
	c := cutoff.Unix()
	if _, err := s.db.ExecContext(ctx, `DELETE FROM links WHERE expires_at<>0 AND expires_at<?`, c); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `DELETE FROM tunnels WHERE (closed_at<>0 AND closed_at<?) OR expires_at<?`, c, c)
	return err
}
