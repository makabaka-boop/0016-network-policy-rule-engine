package model

// EvaluationStat is a single aggregated bucket of decision history.
type EvaluationStat struct {
	Group string `json:"group"`
	Value string `json:"value"`
	Count int64  `json:"count"`
}

// EvaluationStats is the aggregated decision-history summary returned by the
// statistics endpoint. It groups persisted FlowEvaluation rows by protocol,
// by action and by hour of evaluation.
type EvaluationStats struct {
	Total      int64            `json:"total"`
	ByProtocol []EvaluationStat `json:"by_protocol"`
	ByAction   []EvaluationStat `json:"by_action"`
	ByHour     []EvaluationStat `json:"by_hour"`
}
