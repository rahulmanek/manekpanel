ALTER TABLE mail_ledger DROP CONSTRAINT IF EXISTS mail_ledger_direction_check;
ALTER TABLE mail_ledger ADD CONSTRAINT mail_ledger_direction_check CHECK (direction IN ('inbound', 'outbound', 'system'));
