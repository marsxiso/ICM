CREATE TABLE IF NOT EXISTS mic2.notifications (
  id bigserial PRIMARY KEY,
  recipient_employee_id bigint NOT NULL REFERENCES mic2.employees(id) ON DELETE CASCADE,
  event_key text NOT NULL,
  category text NOT NULL CHECK (category IN ('qc','defects','production','shift','system')),
  title text NOT NULL,
  message text NOT NULL,
  target_page text NOT NULL DEFAULT 'overview',
  created_at timestamptz NOT NULL DEFAULT now(),
  read_at timestamptz,
  UNIQUE (recipient_employee_id, event_key)
);
CREATE INDEX IF NOT EXISTS notifications_recipient_unread_idx
  ON mic2.notifications(recipient_employee_id, created_at DESC)
  WHERE read_at IS NULL;
CREATE INDEX IF NOT EXISTS notifications_recipient_created_idx
  ON mic2.notifications(recipient_employee_id, created_at DESC);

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
