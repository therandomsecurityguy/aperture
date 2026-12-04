CREATE TABLE "action_events" (
	"id" text PRIMARY KEY NOT NULL,
	"session_id" text NOT NULL,
	"turn_id" text,
	"seq" integer NOT NULL,
	"ts" timestamp with time zone NOT NULL,
	"tool_name" text NOT NULL,
	"kind" text NOT NULL,
	"tool_class" text NOT NULL,
	"input" text,
	"target_host" text,
	"target_path" text,
	"risk_signals" jsonb,
	"user_email" text NOT NULL,
	"machine_id" text NOT NULL,
	"agent_id" text NOT NULL
);
--> statement-breakpoint
CREATE TABLE "agent_hooks" (
	"id" text PRIMARY KEY NOT NULL,
	"machine_id" text NOT NULL,
	"tool" text NOT NULL,
	"event" text NOT NULL,
	"matcher" text,
	"command" text NOT NULL,
	"remote_script" boolean DEFAULT false NOT NULL,
	"world_readable" boolean DEFAULT false NOT NULL,
	"source" text NOT NULL,
	"first_seen_at" timestamp with time zone DEFAULT now() NOT NULL,
	"last_seen_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "agent_skills" (
	"id" text PRIMARY KEY NOT NULL,
	"machine_id" text NOT NULL,
	"tool" text NOT NULL,
	"name" text NOT NULL,
	"path" text NOT NULL,
	"has_skill_md" boolean DEFAULT false NOT NULL,
	"kind" text DEFAULT 'skill' NOT NULL,
	"description" text,
	"first_seen_at" timestamp with time zone DEFAULT now() NOT NULL,
	"last_seen_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "credential_findings" (
	"id" text PRIMARY KEY NOT NULL,
	"machine_id" text NOT NULL,
	"source" text NOT NULL,
	"pattern" text NOT NULL,
	"redacted" text NOT NULL,
	"world_readable" boolean DEFAULT false NOT NULL,
	"first_seen_at" timestamp with time zone DEFAULT now() NOT NULL,
	"last_seen_at" timestamp with time zone DEFAULT now() NOT NULL,
	"occurrence_count" integer DEFAULT 1 NOT NULL
);
--> statement-breakpoint
CREATE TABLE "ingest_batches" (
	"batch_id" text PRIMARY KEY NOT NULL,
	"machine_id" text NOT NULL,
	"session_count" integer NOT NULL,
	"received_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "machine_tools" (
	"id" text PRIMARY KEY NOT NULL,
	"machine_id" text NOT NULL,
	"tool_slug" text NOT NULL,
	"detected_via" text NOT NULL,
	"detail" text NOT NULL,
	"version" text,
	"last_seen_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "machines" (
	"machine_id" text PRIMARY KEY NOT NULL,
	"hostname" text NOT NULL,
	"user_email" text NOT NULL,
	"interval_minutes" integer DEFAULT 30 NOT NULL,
	"last_checkin" timestamp with time zone,
	"batches_acked" integer DEFAULT 0 NOT NULL,
	"sessions_shipped" integer DEFAULT 0 NOT NULL,
	"duration_ms" integer DEFAULT 0 NOT NULL,
	"source_errors" jsonb,
	"sources_present" jsonb
);
--> statement-breakpoint
CREATE TABLE "mcp_servers" (
	"id" text PRIMARY KEY NOT NULL,
	"machine_id" text NOT NULL,
	"tool" text NOT NULL,
	"name" text NOT NULL,
	"transport" text NOT NULL,
	"command" text,
	"url_host" text,
	"env_keys" jsonb,
	"has_inline_secret" boolean DEFAULT false NOT NULL,
	"source" text NOT NULL,
	"first_seen_at" timestamp with time zone DEFAULT now() NOT NULL,
	"last_seen_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "sessions" (
	"id" text PRIMARY KEY NOT NULL,
	"external_session_id" text NOT NULL,
	"tool_slug" text NOT NULL,
	"agent_id" text NOT NULL,
	"user_email" text NOT NULL,
	"machine_id" text NOT NULL,
	"hostname" text NOT NULL,
	"started_at" timestamp with time zone NOT NULL,
	"ended_at" timestamp with time zone,
	"repo_remote" text,
	"git_branch" text,
	"tags" jsonb,
	"first_seen_at" timestamp with time zone DEFAULT now() NOT NULL,
	"last_seen_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "turns" (
	"id" text PRIMARY KEY NOT NULL,
	"session_id" text NOT NULL,
	"external_turn_id" text NOT NULL,
	"ts" timestamp with time zone NOT NULL,
	"model_provider" text,
	"model_slug" text,
	"input_tokens" bigint DEFAULT 0 NOT NULL,
	"output_tokens" bigint DEFAULT 0 NOT NULL,
	"cache_read_tokens" bigint DEFAULT 0 NOT NULL,
	"cache_write_tokens" bigint DEFAULT 0 NOT NULL,
	"tool_call_count" integer
);
--> statement-breakpoint
CREATE INDEX "action_events_session_idx" ON "action_events" USING btree ("session_id");--> statement-breakpoint
CREATE INDEX "action_events_ts_idx" ON "action_events" USING btree ("ts");--> statement-breakpoint
CREATE INDEX "action_events_class_idx" ON "action_events" USING btree ("tool_class");--> statement-breakpoint
CREATE INDEX "agent_hooks_machine_idx" ON "agent_hooks" USING btree ("machine_id");--> statement-breakpoint
CREATE INDEX "agent_skills_machine_idx" ON "agent_skills" USING btree ("machine_id");--> statement-breakpoint
CREATE INDEX "credential_findings_machine_idx" ON "credential_findings" USING btree ("machine_id");--> statement-breakpoint
CREATE INDEX "machine_tools_machine_idx" ON "machine_tools" USING btree ("machine_id");--> statement-breakpoint
CREATE INDEX "mcp_servers_machine_idx" ON "mcp_servers" USING btree ("machine_id");--> statement-breakpoint
CREATE UNIQUE INDEX "sessions_tool_external_uq" ON "sessions" USING btree ("tool_slug","external_session_id");--> statement-breakpoint
CREATE UNIQUE INDEX "turns_session_external_uq" ON "turns" USING btree ("session_id","external_turn_id");--> statement-breakpoint
CREATE INDEX "turns_ts_idx" ON "turns" USING btree ("ts");