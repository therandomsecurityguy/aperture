CREATE TABLE "access_reviews" (
	"id" text PRIMARY KEY NOT NULL,
	"agent_row_id" text NOT NULL,
	"agent_id" text NOT NULL,
	"owner_email" text NOT NULL,
	"period_start" timestamp with time zone NOT NULL,
	"period_end" timestamp with time zone NOT NULL,
	"scope_snapshot" jsonb NOT NULL,
	"status" text DEFAULT 'pending' NOT NULL,
	"attested_by" text,
	"attested_at" timestamp with time zone,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "capture_blobs" (
	"id" text PRIMARY KEY NOT NULL,
	"session_id" text NOT NULL,
	"machine_id" text NOT NULL,
	"kind" text NOT NULL,
	"locator" text NOT NULL,
	"seal_version" integer DEFAULT 1 NOT NULL,
	"key_id" text NOT NULL,
	"bytes" integer NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "decoys" (
	"id" text PRIMARY KEY NOT NULL,
	"machine_id" text NOT NULL,
	"path" text NOT NULL,
	"pattern" text NOT NULL,
	"fingerprint" text NOT NULL,
	"planted_by" text NOT NULL,
	"planted_at" timestamp with time zone DEFAULT now() NOT NULL,
	"touched_at" timestamp with time zone,
	"active" boolean DEFAULT true NOT NULL
);
--> statement-breakpoint
CREATE TABLE "holds" (
	"id" text PRIMARY KEY NOT NULL,
	"source_kind" text NOT NULL,
	"source_id" text NOT NULL,
	"machine_id" text,
	"agent_id" text,
	"owner_email" text,
	"title" text NOT NULL,
	"context" jsonb NOT NULL,
	"status" text DEFAULT 'pending' NOT NULL,
	"decided_by" text,
	"decided_at" timestamp with time zone,
	"expires_at" timestamp with time zone,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE UNIQUE INDEX "access_reviews_agent_period_uq" ON "access_reviews" USING btree ("agent_row_id","period_start");--> statement-breakpoint
CREATE INDEX "access_reviews_status_idx" ON "access_reviews" USING btree ("status");--> statement-breakpoint
CREATE INDEX "capture_blobs_session_idx" ON "capture_blobs" USING btree ("session_id");--> statement-breakpoint
CREATE UNIQUE INDEX "decoys_fingerprint_uq" ON "decoys" USING btree ("fingerprint");--> statement-breakpoint
CREATE INDEX "decoys_machine_idx" ON "decoys" USING btree ("machine_id");--> statement-breakpoint
CREATE UNIQUE INDEX "holds_source_uq" ON "holds" USING btree ("source_kind","source_id");--> statement-breakpoint
CREATE INDEX "holds_status_idx" ON "holds" USING btree ("status");