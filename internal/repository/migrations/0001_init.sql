CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE IF NOT EXISTS rules (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    source_cidr TEXT NOT NULL,
    dest_cidr   TEXT NOT NULL,
    protocol    TEXT NOT NULL,
    port_start  INT  NOT NULL,
    port_end    INT  NOT NULL,
    action      TEXT NOT NULL,
    priority    INT  NOT NULL,
    status      TEXT NOT NULL DEFAULT 'ACTIVE',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_rules_status_priority ON rules (status, priority);
CREATE INDEX IF NOT EXISTS idx_rules_source_cidr ON rules (source_cidr);
CREATE INDEX IF NOT EXISTS idx_rules_dest_cidr ON rules (dest_cidr);

CREATE TABLE IF NOT EXISTS rule_versions (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    rule_id     UUID NOT NULL REFERENCES rules(id) ON DELETE CASCADE,
    change_type TEXT NOT NULL,
    before_json JSONB,
    after_json  JSONB,
    operator    TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_rule_versions_rule_id ON rule_versions (rule_id);

CREATE TABLE IF NOT EXISTS flow_evaluations (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    source_ip       TEXT NOT NULL,
    dest_ip         TEXT NOT NULL,
    protocol        TEXT NOT NULL,
    source_port     INT NOT NULL,
    dest_port       INT NOT NULL,
    decision        TEXT NOT NULL,
    matched_rule_id UUID REFERENCES rules(id) ON DELETE SET NULL,
    match_reason    TEXT NOT NULL DEFAULT '',
    evaluated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_flow_evaluations_source_ip ON flow_evaluations (source_ip);
CREATE INDEX IF NOT EXISTS idx_flow_evaluations_decision ON flow_evaluations (decision);

CREATE TABLE IF NOT EXISTS conflict_reports (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    rule_a_id     UUID NOT NULL REFERENCES rules(id) ON DELETE CASCADE,
    rule_b_id     UUID NOT NULL REFERENCES rules(id) ON DELETE CASCADE,
    conflict_type TEXT NOT NULL,
    detail        TEXT NOT NULL DEFAULT '',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_conflict_reports_rule_a ON conflict_reports (rule_a_id);
CREATE INDEX IF NOT EXISTS idx_conflict_reports_rule_b ON conflict_reports (rule_b_id);
