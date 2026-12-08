-- Incoming customer-supplied raw material: receipt, QC gate, quarantine and traceable allocations.
-- Quantities are kept in the unit declared on each receipt line; no implicit unit conversion.

CREATE TABLE mic2.incoming_material_receipts (
  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  receipt_no TEXT NOT NULL UNIQUE,
  received_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  supplier_name TEXT NOT NULL,
  customer_name TEXT,
  delivery_note_no TEXT,
  general_note TEXT,
  status TEXT NOT NULL DEFAULT 'pending_qc'
    CHECK (status IN ('pending_qc','in_qc','partially_admitted','admitted','quarantine','rejected')),
  created_by BIGINT NOT NULL REFERENCES mic2.employees(id) ON DELETE RESTRICT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE mic2.incoming_material_items (
  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  receipt_id BIGINT NOT NULL REFERENCES mic2.incoming_material_receipts(id) ON DELETE RESTRICT,
  line_no INTEGER NOT NULL CHECK (line_no > 0),
  material_name TEXT NOT NULL,
  steel_grade TEXT NOT NULL,
  material_size TEXT NOT NULL,
  batch_no TEXT,
  unit_code TEXT NOT NULL CHECK (unit_code IN ('kg','pcs','m','sheet','bar','other')),
  unit_label TEXT,
  received_quantity NUMERIC(14,3) NOT NULL CHECK (received_quantity > 0),
  admitted_quantity NUMERIC(14,3) NOT NULL DEFAULT 0 CHECK (admitted_quantity >= 0),
  allocated_quantity NUMERIC(14,3) NOT NULL DEFAULT 0 CHECK (allocated_quantity >= 0),
  consumed_quantity NUMERIC(14,3) NOT NULL DEFAULT 0 CHECK (consumed_quantity >= 0),
  quarantined_quantity NUMERIC(14,3) NOT NULL DEFAULT 0 CHECK (quarantined_quantity >= 0),
  rejected_quantity NUMERIC(14,3) NOT NULL DEFAULT 0 CHECK (rejected_quantity >= 0),
  note TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (receipt_id,line_no),
  CHECK (admitted_quantity + quarantined_quantity + rejected_quantity <= received_quantity),
  CHECK (allocated_quantity <= admitted_quantity),
  CHECK (consumed_quantity <= allocated_quantity)
);

CREATE TABLE mic2.incoming_material_documents (
  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  item_id BIGINT NOT NULL REFERENCES mic2.incoming_material_items(id) ON DELETE RESTRICT,
  document_type TEXT NOT NULL CHECK (document_type IN ('delivery_note','quality_certificate','material_passport','other')),
  document_no TEXT,
  file_uri TEXT,
  original_filename TEXT,
  checked BOOLEAN NOT NULL DEFAULT FALSE,
  checked_by BIGINT REFERENCES mic2.employees(id) ON DELETE RESTRICT,
  checked_at TIMESTAMPTZ,
  note TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE mic2.incoming_material_inspections (
  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  item_id BIGINT NOT NULL REFERENCES mic2.incoming_material_items(id) ON DELETE RESTRICT,
  controller_id BIGINT NOT NULL REFERENCES mic2.employees(id) ON DELETE RESTRICT,
  document_match BOOLEAN NOT NULL,
  grade_match BOOLEAN NOT NULL,
  characteristics_match BOOLEAN NOT NULL,
  quantity_match BOOLEAN NOT NULL,
  visual_corrosion BOOLEAN NOT NULL DEFAULT FALSE,
  visual_damage BOOLEAN NOT NULL DEFAULT FALSE,
  visual_deformation BOOLEAN NOT NULL DEFAULT FALSE,
  visual_contamination BOOLEAN NOT NULL DEFAULT FALSE,
  visual_other TEXT,
  decision TEXT NOT NULL CHECK (decision IN ('admitted','quarantine','rejected')),
  checked_quantity NUMERIC(14,3) NOT NULL CHECK (checked_quantity > 0),
  comment TEXT,
  inspected_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE mic2.incoming_material_allocations (
  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  item_id BIGINT NOT NULL REFERENCES mic2.incoming_material_items(id) ON DELETE RESTRICT,
  cycle_id BIGINT NOT NULL REFERENCES mic2.production_cycles(id) ON DELETE RESTRICT,
  allocated_quantity NUMERIC(14,3) NOT NULL CHECK (allocated_quantity > 0),
  returned_quantity NUMERIC(14,3) NOT NULL DEFAULT 0 CHECK (returned_quantity >= 0),
  consumed_quantity NUMERIC(14,3) NOT NULL DEFAULT 0 CHECK (consumed_quantity >= 0),
  allocated_by BIGINT NOT NULL REFERENCES mic2.employees(id) ON DELETE RESTRICT,
  allocated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  note TEXT,
  CHECK (returned_quantity + consumed_quantity <= allocated_quantity)
);

CREATE TABLE mic2.incoming_material_movements (
  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  item_id BIGINT NOT NULL REFERENCES mic2.incoming_material_items(id) ON DELETE RESTRICT,
  allocation_id BIGINT REFERENCES mic2.incoming_material_allocations(id) ON DELETE RESTRICT,
  movement_type TEXT NOT NULL CHECK (movement_type IN ('admitted','quarantined','rejected','allocated','returned','consumed','correction')),
  quantity NUMERIC(14,3) NOT NULL CHECK (quantity > 0),
  unit_code TEXT NOT NULL,
  performed_by BIGINT NOT NULL REFERENCES mic2.employees(id) ON DELETE RESTRICT,
  occurred_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  note TEXT
);

CREATE INDEX incoming_material_receipts_status_idx ON mic2.incoming_material_receipts(status,received_at DESC);
CREATE INDEX incoming_material_items_receipt_idx ON mic2.incoming_material_items(receipt_id,line_no);
CREATE INDEX incoming_material_allocations_cycle_idx ON mic2.incoming_material_allocations(cycle_id,allocated_at DESC);
CREATE INDEX incoming_material_movements_item_idx ON mic2.incoming_material_movements(item_id,occurred_at DESC);
