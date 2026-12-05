CREATE TABLE "policy_grants" (
	"id" text PRIMARY KEY NOT NULL,
	"hold_id" text NOT NULL,
	"agent_id" text NOT NULL,
	"tool_class" text NOT NULL,
	"granted_by" text NOT NULL,
	"granted_at" timestamp with time zone DEFAULT now() NOT NULL,
	"expires_at" timestamp with time zone NOT NULL,
	"active" boolean DEFAULT true NOT NULL
);
--> statement-breakpoint
CREATE UNIQUE INDEX "policy_grants_hold_uq" ON "policy_grants" USING btree ("hold_id");