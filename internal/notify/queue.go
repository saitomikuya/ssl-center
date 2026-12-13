package notify

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"ssl-center/internal/db"
	"ssl-center/internal/model"
)

func WithDurableDelivery() Option {
	return func(n *WebhookNotifier) { n.wake = make(chan struct{}, 2) }
}
func deliveryKey(event string, id int64, endpoint string) string {
	return fmt.Sprintf("delivery:%s:%d:%x", event, id, sha256.Sum256([]byte(endpoint)))
}
func (n *WebhookNotifier) queue(ctx context.Context, targets []model.Webhook, payload model.WebhookPayload, body []byte) error {
	items := []db.Delivery{}
	for _, w := range targets {
		if !webhookSubscribed(w.EventsJSON, payload.Event) {
			continue
		}
		sealed, err := n.cipher.Encrypt(string(body), deliveryKey(payload.EventID, w.ID, w.URL))
		if err != nil {
			return err
		}
		items = append(items, db.Delivery{EventID: payload.EventID, WebhookID: w.ID, Event: payload.Event, Payload: sealed, NextAttempt: n.clock()})
	}
	if len(items) == 0 {
		return nil
	}
	if err := n.db.QueueDeliveries(ctx, items); err != nil {
		return err
	}
	for range min(len(items), cap(n.wake)) {
		select {
		case n.wake <- struct{}{}:
		default:
		}
	}
	return nil
}

// At-least-once delivery. Reuse the same signed event id on retry and after
// process restarts. Never forward a queued payload to an edited endpoint.
func (n *WebhookNotifier) Run(ctx context.Context, maint model.MaintenanceCoordinator) {
	if n.wake == nil {
		return
	}
	var workers sync.WaitGroup
	for range cap(n.wake) {
		workers.Go(func() {
			ticker := time.NewTicker(time.Second)
			defer ticker.Stop()
			for {
				if ctx.Err() != nil {
					return
				}
				if (maint == nil || !maint.IsActive()) && !n.db.Blocked() && n.db.Traffic.TryRLock() {
					progress := n.processOne(ctx)
					n.db.Traffic.RUnlock()
					if progress {
						continue
					}
				}
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
				case <-n.wake:
				}
			}
		})
	}
	workers.Wait()
}

func (n *WebhookNotifier) processOne(ctx context.Context) bool {
	job, err := n.db.ClaimDelivery(ctx, n.clock())
	if err != nil || job == nil {
		return false
	}
	job.Status = "failed"
	job.LastError = "通知目标已停用或变更"
	wh, err := n.db.GetWebhook(ctx, job.WebhookID)
	if err == nil && wh.Enabled && webhookSubscribed(wh.EventsJSON, job.Event) {
		payload, err := n.cipher.Decrypt(job.Payload, deliveryKey(job.EventID, wh.ID, wh.URL))
		if err == nil && json.Valid([]byte(payload)) {
			code, err := n.deliver(ctx, wh, []byte(payload), job.EventID)
			if err == nil {
				job.Status = "delivered"
				job.LastError = ""
			} else {
				job.LastError = strings.ReplaceAll(n.redact(err.Error()), wh.URL, "[webhook]")
				if (code == 0 || code == http.StatusTooManyRequests || code >= 500) && job.Attempts < maxAttempts {
					job.Status = "queued"
					job.NextAttempt = n.clock().Add(n.retryDelay(job.Attempts - 1))
				}
			}
		}
	}
	if ctx.Err() != nil && job.Status != "delivered" {
		job.Status = "queued"
		job.NextAttempt = n.clock()
	}
	if err := n.db.FinishDelivery(context.WithoutCancel(ctx), job); err != nil {
		return false
	}
	return true
}
