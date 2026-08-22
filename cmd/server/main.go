package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/example/network-policy-rule-engine/internal/api"
	"github.com/example/network-policy-rule-engine/internal/config"
	"github.com/example/network-policy-rule-engine/internal/repository"
)

func main() {
	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("load config: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	store, err := repository.New(ctx, cfg.DatabaseURL)
	if err != nil {
		log.Fatalf("connect database: %v", err)
	}
	defer store.Close()

	if err := repository.Migrate(ctx, store); err != nil {
		log.Fatalf("migrate: %v", err)
	}

	srv := api.NewServer(cfg, store)
	handler := srv.Handler()
	runner := srv.ConflictRunner()
	runner.Start()
	defer runner.Stop()

	addr := ":" + cfg.Port
	log.Printf("network policy rule engine listening on %s", addr)
	httpServer := &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
	}

	if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("server error: %v", err)
		os.Exit(1)
	}
}
