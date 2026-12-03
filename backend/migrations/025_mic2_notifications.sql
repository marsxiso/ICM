-- Upgrade the legacy MIC notifications table without discarding its records.
CREATE TABLE IF NOT EXISTS mic2.notifications (
  id bigserial PRIMARY KEY,
  recipient_employee_id bigint NOT NULL,
  event_key text NOT NULL,
  category text NOT NULL DEFAULT 'system',
  title text NOT NULL DEFAULT 'Уведомление',
  message text NOT NULL,
  target_page text NOT NULL DEFAULT 'overview',
  created_at timestamptz NOT NULL DEFAULT now(),
  read_at timestamptz
);

ALTER TABLE mic2.notifications
  ADD COLUMN IF NOT EXISTS recipient_employee_id bigint,
  ADD COLUMN IF NOT EXISTS event_key text,
  ADD COLUMN IF NOT EXISTS message text,
  ADD COLUMN IF NOT EXISTS target_page text NOT NULL DEFAULT 'overview';

-- Backfill from the previous schema's recipient_id/body columns.
UPDATE mic2.notifications
SET recipient_employee_id=recipient_id
WHERE recipient_employee_id IS NULL;
UPDATE mic2.notifications
SET message=body
WHERE message IS NULL;
UPDATE mic2.notifications
SET event_key='legacy:'||id::text
WHERE event_key IS NULL;
UPDATE mic2.notifications
SET message=COALESCE(message,title,'Уведомление')
WHERE message IS NULL;

-- The legacy-only fields are no longer required for newly-created records.
ALTER TABLE mic2.notifications
  ALTER COLUMN recipient_id DROP NOT NULL,
  ALTER COLUMN body DROP NOT NULL;
ALTER TABLE mic2.notifications
  DROP CONSTRAINT IF EXISTS notifications_category_check;

ALTER TABLE mic2.notifications
  ALTER COLUMN recipient_employee_id SET NOT NULL,
  ALTER COLUMN event_key SET NOT NULL,
  ALTER COLUMN message SET NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS notifications_recipient_event_key_uidx
  ON mic2.notifications(recipient_employee_id,event_key);
CREATE INDEX IF NOT EXISTS notifications_recipient_unread_idx
  ON mic2.notifications(recipient_employee_id,created_at DESC)
  WHERE read_at IS NULL;
CREATE INDEX IF NOT EXISTS notifications_recipient_created_idx
  ON mic2.notifications(recipient_employee_id,created_at DESC);

CREATE TABLE IF NOT EXISTS mic2.notification_preferences (
  employee_id bigint PRIMARY KEY REFERENCES mic2.employees(id) ON DELETE CASCADE,
  in_app_enabled boolean NOT NULL DEFAULT true,
  push_enabled boolean NOT NULL DEFAULT false,
  qc_enabled boolean NOT NULL DEFAULT true,
  defects_enabled boolean NOT NULL DEFAULT true,
  production_enabled boolean NOT NULL DEFAULT true,
  shift_enabled boolean NOT NULL DEFAULT true,
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS mic2.push_subscriptions (
  id bigserial PRIMARY KEY,
  employee_id bigint NOT NULL REFERENCES mic2.employees(id) ON DELETE CASCADE,
  endpoint text NOT NULL UNIQUE,
  subscription jsonb NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  last_used_at timestamptz
);
