package db

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"ssl-center/internal/crypto"
)

const protectedPrefix = "sealed:"

// AttachCipher is called at startup and on the candidate DB before a restore.
// The shared cipher's key rotates as part of the same maintenance window.
func (d *DB) AttachCipher(c *crypto.Cipher) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.cipher = c
}
func (d *DB) seal(value, aad string) (string, error) {
	if value == "" || d.cipher == nil {
		return value, nil
	}
	v, err := d.cipher.Encrypt(value, aad)
	if err != nil {
		return "", err
	}
	return protectedPrefix + v, nil
}
func (d *DB) unseal(value, aad string) (string, error) {
	if !strings.HasPrefix(value, protectedPrefix+crypto.EnvelopePrefix) {
		return value, nil
	}
	if d.cipher == nil {
		return "", errors.New("missing data encryption key")
	}
	return d.cipher.Decrypt(strings.TrimPrefix(value, protectedPrefix), aad)
}

func (d *DB) ProtectExisting(ctx context.Context) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.cipher == nil {
		return errors.New("missing data encryption key")
	}
	conn, err := d.conn()
	if err != nil {
		return err
	}
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, field := range [][2]string{{"deployments", "reload_webhook_url"}, {"webhooks", "url"}, {"caddy_snapshots", "content"}, {"deployments", "recovery_enc"}} {
		table, col := field[0], field[1]
		aad := table + ":" + col
		rows, err := tx.QueryContext(ctx, fmt.Sprintf("SELECT id,%s FROM %s WHERE %s<>''", col, table, col))
		if err != nil {
			return err
		}
		for rows.Next() {
			var id int64
			var value string
			if err := rows.Scan(&id, &value); err != nil {
				rows.Close()
				return err
			}
			if strings.HasPrefix(value, protectedPrefix+crypto.EnvelopePrefix) {
				if _, err := d.unseal(value, aad); err != nil {
					rows.Close()
					return fmt.Errorf("verify %s row %d: %w", aad, id, err)
				}
				continue
			}
			encoded, err := d.seal(value, aad)
			if err != nil {
				rows.Close()
				return err
			}
			if _, err = tx.ExecContext(ctx, fmt.Sprintf("UPDATE %s SET %s=? WHERE id=?", table, col), encoded, id); err != nil {
				rows.Close()
				return err
			}
		}
		if err = rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
	}
	return tx.Commit()
}

func (d *DB) SetRecovery(ctx context.Context, id int64, data string) error {
	d.mu.RLock()
	defer d.mu.RUnlock()
	conn, err := d.conn()
	if err != nil {
		return err
	}
	if d.cipher == nil && data != "" {
		return errors.New("missing recovery encryption key")
	}
	sealed, err := d.seal(data, "deployments:recovery_enc")
	if err != nil {
		return err
	}
	res, err := conn.ExecContext(ctx, "UPDATE deployments SET recovery_enc=?,recovery_pending=? WHERE id=?", sealed, data != "", id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return ErrNotFound
	}
	return nil
}
func (d *DB) Recovery(ctx context.Context, id int64) (string, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	conn, err := d.conn()
	if err != nil {
		return "", err
	}
	var value string
	err = conn.QueryRowContext(ctx, "SELECT recovery_enc FROM deployments WHERE id=? AND recovery_pending=1", id).Scan(&value)
	if err != nil {
		return "", mapSQLiteErr(err)
	}
	return d.unseal(value, "deployments:recovery_enc")
}
