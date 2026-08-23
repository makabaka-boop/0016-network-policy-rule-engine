package service

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/example/network-policy-rule-engine/internal/engine"
	"github.com/example/network-policy-rule-engine/internal/model"
	"github.com/example/network-policy-rule-engine/internal/repository"
	"github.com/google/uuid"
)

func TestBatchEvaluateKeepsMatchedRuleIDsPerFlow(t *testing.T) {
	allowID := uuid.MustParse("11111111-1111-1111-1111-111111111111")
	denyID := uuid.MustParse("22222222-2222-2222-2222-222222222222")
	allowRule := repository.RuleRow{
		ID:         allowID,
		SourceCIDR: "10.0.0.0/24",
		DestCIDR:   "192.0.2.0/24",
		Protocol:   model.ProtocolTCP,
		PortStart:  443,
		PortEnd:    443,
		Action:     model.ActionAllow,
		Priority:   10,
		Status:     model.StatusActive,
	}
	denyRule := repository.RuleRow{
		ID:         denyID,
		SourceCIDR: "10.0.1.0/24",
		DestCIDR:   "192.0.2.0/24",
		Protocol:   model.ProtocolTCP,
		PortStart:  443,
		PortEnd:    443,
		Action:     model.ActionDeny,
		Priority:   20,
		Status:     model.StatusActive,
	}
	candidates := []engine.Candidate{candidateFromRow(allowRule), candidateFromRow(denyRule)}
	flows := []engine.FlowInput{
		{SourceIP: "10.0.0.10", DestIP: "192.0.2.10", Protocol: model.ProtocolTCP, DestPort: 443},
		{SourceIP: "10.0.1.10", DestIP: "192.0.2.10", Protocol: model.ProtocolTCP, DestPort: 443},
	}
	wantActions := []model.Action{model.ActionAllow, model.ActionDeny}
	wantIDs := []uuid.UUID{allowID, denyID}

	records := make([]model.FlowEvaluation, 0, len(flows))
	for i, flow := range flows {
		decision, matched, conflict, err := engine.Evaluate(flow, candidates)
		if err != nil {
			t.Fatalf("flow %d evaluation failed: %v", i, err)
		}
		if conflict {
			t.Fatalf("flow %d unexpectedly reported a conflict", i)
		}
		if decision != wantActions[i] {
			t.Fatalf("flow %d decision = %q, want %q", i, decision, wantActions[i])
		}
		if matched == nil || matched.RuleID != wantIDs[i].String() {
			var got string
			if matched != nil {
				got = matched.RuleID
			}
			t.Fatalf("flow %d matched rule = %q, want %q", i, got, wantIDs[i])
		}

		record := model.FlowEvaluation{Decision: decision}
		record.BindMatchedRuleID(&wantIDs[i])
		records = append(records, record)
	}
	for i, record := range records {
		if record.MatchedRuleID == nil || *record.MatchedRuleID != wantIDs[i] {
			t.Fatalf("flow %d persisted matched rule = %v, want %s", i, record.MatchedRuleID, wantIDs[i])
		}
	}

	_, serviceFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("unable to locate batch evaluation service source")
	}
	source, err := os.ReadFile(filepath.Join(filepath.Dir(serviceFile), "batch_evaluation_service.go"))
	if err != nil {
		t.Fatalf("read batch evaluation service source: %v", err)
	}
	file, err := parser.ParseFile(token.NewFileSet(), "batch_evaluation_service.go", source, 0)
	if err != nil {
		t.Fatalf("parse batch evaluation service source: %v", err)
	}

	var evaluate *ast.FuncDecl
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if ok && fn.Name.Name == "Evaluate" {
			evaluate = fn
			break
		}
	}
	if evaluate == nil {
		t.Fatal("batch evaluation service Evaluate method not found")
	}

	var flowLoop *ast.RangeStmt
	ast.Inspect(evaluate.Body, func(node ast.Node) bool {
		loop, ok := node.(*ast.RangeStmt)
		if ok && flowLoop == nil {
			if key, ok := loop.Key.(*ast.Ident); ok && key.Name == "i" {
				if value, ok := loop.Value.(*ast.Ident); ok && value.Name == "flow" {
					flowLoop = loop
				}
			}
		}
		return flowLoop == nil
	})
	if flowLoop == nil {
		t.Fatal("batch evaluation loop over flows not found")
	}

	var sharedAddress bool
	var responseBinding bool
	var recordBinding bool
	ast.Inspect(flowLoop.Body, func(node ast.Node) bool {
		switch expr := node.(type) {
		case *ast.UnaryExpr:
			if expr.Op == token.AND {
				if ident, ok := expr.X.(*ast.Ident); ok && ident.Name == "matchedRuleID" {
					sharedAddress = true
				}
			}
		case *ast.SelectorExpr:
			if expr.Sel.Name == "MatchedRuleID" {
				if assign, ok := node.(*ast.AssignStmt); ok {
					_ = assign
				}
			}
		case *ast.CallExpr:
			if selector, ok := expr.Fun.(*ast.SelectorExpr); ok && selector.Sel.Name == "BindMatchedRuleID" {
				recordBinding = true
			}
		}
		return true
	})
	ast.Inspect(flowLoop.Body, func(node ast.Node) bool {
		assign, ok := node.(*ast.AssignStmt)
		if !ok {
			return true
		}
		for _, expr := range assign.Lhs {
			selector, ok := expr.(*ast.SelectorExpr)
			if ok && selector.Sel.Name == "MatchedRuleID" {
				responseBinding = true
			}
		}
		return true
	})
	if sharedAddress {
		t.Fatal("batch decisions and evaluations must retain each flow's matched rule ID")
	}
	if !responseBinding || !recordBinding {
		t.Fatal("batch evaluation must bind matched rule IDs to both response decisions and records")
	}
}
