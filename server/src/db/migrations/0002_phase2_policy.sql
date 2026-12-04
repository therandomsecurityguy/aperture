CREATE TABLE "policy_decisions" (
	"id" text PRIMARY KEY NOT NULL,
	"event_id" text NOT NULL,
	"session_id" text NOT NULL,
	"agent_id" text NOT NULL,
	"machine_id" text NOT NULL,
	"tool_name" text NOT NULL,
	"tool_class" text NOT NULL,
	"mode" text NOT NULL,
	"decision" text NOT NULL,
	"rule" text NOT NULL,
	"risk_signals" jsonb,
	"ts" timestamp with time zone NOT NULL,
	"evaluated_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE INDEX "policy_decisions_decision_idx" ON "policy_decisions" USING btree ("decision");--> statement-breakpoint
CREATE INDEX "policy_decisions_agent_idx" ON "policy_decisions" USING btree ("agent_id");