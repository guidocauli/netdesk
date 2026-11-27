-- NetDesk - Guido Cauli <guido.cauli@gmail.com>
-- Funzioni di gestione: note e nome manuale degli asset, accettazione del
-- rischio sulle incongruenze, registro delle azioni. Dialetto PostgreSQL.

-- +goose Up
ALTER TABLE asset ADD COLUMN notes TEXT;
ALTER TABLE asset ADD COLUMN name_locked BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE finding ADD COLUMN ack_at DATETIME(6);
ALTER TABLE finding ADD COLUMN ack_by VARCHAR(255);
ALTER TABLE finding ADD COLUMN ack_note TEXT;
ALTER TABLE finding ADD COLUMN ack_until DATETIME(6);
CREATE INDEX action_log_at ON action_log (at);
CREATE INDEX finding_subject ON finding (subject_ref);

-- +goose Down
DROP INDEX finding_subject ON finding;
DROP INDEX action_log_at ON action_log;
ALTER TABLE finding DROP COLUMN ack_until;
ALTER TABLE finding DROP COLUMN ack_note;
ALTER TABLE finding DROP COLUMN ack_by;
ALTER TABLE finding DROP COLUMN ack_at;
ALTER TABLE asset DROP COLUMN name_locked;
ALTER TABLE asset DROP COLUMN notes;
