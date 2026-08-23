package service

import (
	"context"
	"log"
	"sync"
	"time"
)

// ConflictTaskRunner periodically runs full conflict detection in the
// background and persists any newly reported conflicts. It is started from
// the server bootstrap and stopped on shutdown.
type ConflictTaskRunner struct {
	conflicts *ConflictService
	interval  time.Duration

	mu     sync.Mutex
	cancel context.CancelFunc
	done   chan struct{}
}

// NewConflictTaskRunner constructs a background conflict detector.
func NewConflictTaskRunner(conflicts *ConflictService, interval time.Duration) *ConflictTaskRunner {
	if interval <= 0 {
		interval = time.Minute
	}
	return &ConflictTaskRunner{conflicts: conflicts, interval: interval}
}

// Start launches the background loop. It is idempotent.
func (r *ConflictTaskRunner) Start() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cancel != nil {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	r.cancel = cancel
	r.done = make(chan struct{})
	go r.loop(ctx)
}

// Stop terminates the background loop and waits for it to exit.
func (r *ConflictTaskRunner) Stop() {
	r.mu.Lock()
	cancel := r.cancel
	r.cancel = nil
	done := r.done
	r.mu.Unlock()
	if cancel != nil {
		cancel()
		<-done
	}
}

func (r *ConflictTaskRunner) loop(ctx context.Context) {
	defer close(r.done)
	ticker := time.NewTicker(r.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			r.runOnce(ctx)
		}
	}
}

// RunOnce performs a single detection pass. It is used by the manual trigger
// endpoint to run full detection on demand.
func (r *ConflictTaskRunner) RunOnce(ctx context.Context) {
	r.runOnce(ctx)
}

func (r *ConflictTaskRunner) runOnce(ctx context.Context) {
	if _, err := r.conflicts.Check(ctx, CheckInput{}); err != nil {
		log.Printf("background conflict detection failed: %v", err)
	}
}
