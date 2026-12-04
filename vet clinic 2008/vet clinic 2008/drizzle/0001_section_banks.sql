ALTER TABLE lectures ADD COLUMN kind TEXT NOT NULL DEFAULT 'lecture' CHECK (kind IN ('lecture', 'section'));
