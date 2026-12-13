package db

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// Delivery is safe to list through the admin API. The encrypted payload never
// leaves the queue, even when the target is unreachable.
type Delivery struct {
	ID          int64     `json:"id"`
	EventID     string    `json:"event_id"`
	WebhookID   int64     `json:"webhook_id"`
	Event       string    `json:"event"`
	Payload     string    `json:"-"`
	Status      string    `json:"status"`
	Attempts    int       `json:"attempts"`
	NextAttempt time.Time `json:"next_attempt"`
	LastError   string    `json:"last_error"`
	CreatedAt   time.Time `json:"created_at"`
}

func (d *DB) QueueDeliveries(ctx context.Context, items []Delivery) error {
	d.mu.RLock()
	defer d.mu.RUnlock()
	conn, err := d.conn()
	if err != nil {
		return err
	}
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, item := range items {
		if _, err := tx.ExecContext(ctx, `INSERT INTO webhook_deliveries(event_id,webhook_id,event_type,payload,next_attempt)
 VALUES(?,?,?,?,?) ON CONFLICT(event_id,webhook_id) DO NOTHING`, item.EventID, item.WebhookID, item.Event, item.Payload, formatDBTime(item.NextAttempt)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (d *DB) ClaimDelivery(ctx context.Context, now time.Time) (*Delivery, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	conn, err := d.conn()
	if err != nil {
		return nil, err
	}
	var item Delivery
	err = conn.QueryRowContext(ctx, `UPDATE webhook_deliveries SET status='sending',attempts=attempts+1 WHERE id=(
 SELECT id FROM webhook_deliveries WHERE status='queued' AND next_attempt<=? ORDER BY next_attempt,id LIMIT 1)
 RETURNING id,event_id,webhook_id,event_type,payload,attempts`, formatDBTime(now)).Scan(&item.ID, &item.EventID, &item.WebhookID, &item.Event, &item.Payload, &item.Attempts)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return &item, err
}

func (d *DB) FinishDelivery(ctx context.Context, item *Delivery) error {
	d.mu.RLock()
	defer d.mu.RUnlock()
	conn, err := d.conn()
	if err != nil {
		return err
	}
	_, err = conn.ExecContext(ctx, `UPDATE webhook_deliveries SET status=?,last_error=?,next_attempt=?,payload=CASE WHEN ?='queued' THEN payload ELSE '' END WHERE id=?`, item.Status, item.LastError, formatDBTime(item.NextAttempt), item.Status, item.ID)
	return err
}

func (d *DB) RecentDeliveries(ctx context.Context, failedOnly bool) ([]Delivery, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	conn, err := d.conn()
	if err != nil {
		return nil, err
	}
	rows, err := conn.QueryContext(ctx, `SELECT id,event_id,webhook_id,event_type,status,attempts,next_attempt,last_error,created_at FROM webhook_deliveries WHERE (?=0 OR status='failed') ORDER BY id DESC LIMIT 50`, failedOnly)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Delivery{}
	for rows.Next() {
		var v Delivery
		var next, created string
		if err := rows.Scan(&v.ID, &v.EventID, &v.WebhookID, &v.Event, &v.Status, &v.Attempts, &next, &v.LastError, &created); err != nil {
			return nil, err
		}
		v.CreatedAt = parseDBTime(created)
		v.NextAttempt = parseDBTime(next)
		out = append(out, v)
	}
	return out, rows.Err()
}
