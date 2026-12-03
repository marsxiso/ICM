ALTER TABLE mic2.production_cycles
  ADD COLUMN IF NOT EXISTS installation_no integer;

COMMENT ON COLUMN mic2.production_cycles.installation_no IS
  'Measurement-card installation selected when the operator takes the bin into work';
