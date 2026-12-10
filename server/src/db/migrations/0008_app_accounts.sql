CREATE TABLE "app_accounts" (
	"id" text PRIMARY KEY NOT NULL,
	"machine_id" text NOT NULL,
	"app" text NOT NULL,
	"account_email" text NOT NULL,
	"plan" text,
	"org_id" text,
	"source" text NOT NULL,
	"first_seen_at" timestamp with time zone DEFAULT now() NOT NULL,
	"last_seen_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE UNIQUE INDEX "app_accounts_uq" ON "app_accounts" USING btree ("machine_id","app","account_email");--> statement-breakpoint
CREATE INDEX "app_accounts_machine_idx" ON "app_accounts" USING btree ("machine_id");