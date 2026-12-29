package server

import (
	"context"
	"errors"
	"time"

	"github.com/webappsgo/postelyra/src/database"
)

type nativeMailQueue struct {
	db *database.DB
}

var errNativeMailQueueUnavailable = errors.New("native mail queue storage is unavailable")

func (q nativeMailQueue) List(ctx context.Context) ([]MailQueueEntry, error) {
	if q.db == nil {
		return nil, errNativeMailQueueUnavailable
	}
	items, err := q.db.ListNativeMailQueue(ctx)
	if err != nil {
		return nil, err
	}
	entries := make([]MailQueueEntry, 0, len(items))
	for _, item := range items {
		entries = append(entries, MailQueueEntry{ID: item.ID, Status: item.Status, ArrivalTime: item.ArrivalTime, MessageSize: item.MessageSize, Sender: item.Sender, Recipients: item.Recipients, Reason: item.Reason, Held: item.Held})
	}
	return entries, nil
}

func (q nativeMailQueue) Flush(ctx context.Context) error {
	if q.db == nil {
		return errNativeMailQueueUnavailable
	}
	return q.db.FlushNativeMailQueue(ctx, time.Now().UTC())
}

func (q nativeMailQueue) SetHeld(ctx context.Context, id string, held bool) error {
	if q.db == nil {
		return errNativeMailQueueUnavailable
	}
	return q.db.SetNativeMailHeld(ctx, id, held, time.Now().UTC())
}

func (q nativeMailQueue) Delete(ctx context.Context, id string) error {
	if q.db == nil {
		return errNativeMailQueueUnavailable
	}
	return q.db.DeleteNativeMail(ctx, id, time.Now().UTC())
}

func (q nativeMailQueue) Retry(ctx context.Context, id string) error {
	if q.db == nil {
		return errNativeMailQueueUnavailable
	}
	return q.db.RetryNativeMail(ctx, id, time.Now().UTC())
}

var _ MailQueueManager = nativeMailQueue{}
