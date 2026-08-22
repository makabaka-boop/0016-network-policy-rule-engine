package api

import (
	"net/http"

	"github.com/example/network-policy-rule-engine/internal/config"
	"github.com/example/network-policy-rule-engine/internal/metrics"
	"github.com/example/network-policy-rule-engine/internal/middleware"
	"github.com/example/network-policy-rule-engine/internal/repository"
	"github.com/example/network-policy-rule-engine/internal/service"
)

// Server holds all dependencies and exposes the HTTP handler.
type Server struct {
	cfg       *config.Config
	store     *repository.Store
	registry  *metrics.Registry
	conflicts *service.ConflictTaskRunner
}

// NewServer wires dependencies and builds the router.
func NewServer(cfg *config.Config, store *repository.Store) *Server {
	return &Server{
		cfg:      cfg,
		store:    store,
		registry: metrics.New(),
	}
}

// ConflictRunner returns the background conflict detector so the bootstrap
// can start and stop it with the process lifecycle.
func (s *Server) ConflictRunner() *service.ConflictTaskRunner {
	return s.conflicts
}

// Registry returns the metrics registry, populated during Handler() build.
func (s *Server) Registry() *metrics.Registry {
	return s.registry
}

// Handler builds the full HTTP router with middleware applied.
func (s *Server) Handler() http.Handler {
	ruleSvc := service.NewRuleService(s.store)
	evalSvc := service.NewEvaluationService(s.store)
	conflictSvc := service.NewConflictService(s.store)
	batchEvalSvc := service.NewBatchEvaluationService(s.store)
	importSvc := service.NewImportService(s.store)
	statsSvc := service.NewStatsService(s.store)

	s.conflicts = service.NewConflictTaskRunner(conflictSvc, 0)

	ruleHandler := &ruleHandler{svc: ruleSvc}
	evalHandler := &evaluationHandler{svc: evalSvc}
	conflictHandler := &conflictHandler{svc: conflictSvc}
	batchEvalHandler := &batchEvaluateHandler{svc: batchEvalSvc}
	importHandler := &importHandler{svc: importSvc}
	statsHandler := &statsHandler{svc: statsSvc}
	conflictTrigger := &conflictTriggerHandler{runner: s.conflicts}
	health := &healthHandler{ping: s.store.Ping}
	metricsHandler := &metricsHandler{registry: s.registry}

	// Instrumented metrics consumed by the Prometheus exposition endpoint.
	s.registry.RegisterCounterVec("http_requests_total", "Total HTTP requests.", []string{"method", "path", "status"})
	s.registry.RegisterGauge("http_inflight_requests", "Currently in-flight HTTP requests.")
	s.registry.RegisterHistogram("http_request_duration_seconds", "HTTP request latency.", []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10})

	mux := http.NewServeMux()

	mux.HandleFunc("POST /v1/rules", ruleHandler.create)
	mux.HandleFunc("GET /v1/rules", ruleHandler.list)
	mux.HandleFunc("GET /v1/rules/{id}", ruleHandler.get)
	mux.HandleFunc("PUT /v1/rules/{id}", ruleHandler.update)
	mux.HandleFunc("DELETE /v1/rules/{id}", ruleHandler.delete)
	mux.HandleFunc("GET /v1/rules/{id}/versions", ruleHandler.versions)
	mux.HandleFunc("POST /v1/rules/{id}/rollback", ruleHandler.rollback)
	mux.HandleFunc("POST /v1/rules/import", importHandler.simulate)

	mux.HandleFunc("POST /v1/evaluate", evalHandler.evaluate)
	mux.HandleFunc("POST /v1/evaluate/batch", batchEvalHandler.evaluate)
	mux.HandleFunc("GET /v1/evaluations", evalHandler.list)
	mux.HandleFunc("GET /v1/evaluations/stats", statsHandler.stats)

	mux.HandleFunc("POST /v1/conflicts/check", conflictHandler.check)
	mux.HandleFunc("POST /v1/conflicts/run", conflictTrigger.trigger)
	mux.HandleFunc("GET /v1/conflicts", conflictHandler.listReports)

	mux.HandleFunc("GET /healthz", health.ServeHTTP)
	mux.HandleFunc("GET /metrics", metricsHandler.ServeHTTP)

	var h http.Handler = mux
	h = middleware.Metrics(h, s.registry)
	h = middleware.Recover(h)
	h = middleware.Logging(h)
	h = middleware.RequestID(h)
	return h
}
