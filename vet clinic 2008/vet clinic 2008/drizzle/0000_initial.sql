CREATE TABLE owner (id INTEGER PRIMARY KEY CHECK (id = 1), identity TEXT NOT NULL, salt TEXT NOT NULL, password_hash TEXT NOT NULL);
--> statement-breakpoint
CREATE TABLE sessions (token TEXT PRIMARY KEY, expires INTEGER NOT NULL);
--> statement-breakpoint
CREATE TABLE lectures (id TEXT PRIMARY KEY, subject INTEGER NOT NULL, title TEXT NOT NULL, position INTEGER NOT NULL, published INTEGER NOT NULL DEFAULT 0);
--> statement-breakpoint
CREATE TABLE resources (id TEXT PRIMARY KEY, lecture TEXT NOT NULL REFERENCES lectures(id), section INTEGER NOT NULL, title TEXT NOT NULL, mime TEXT NOT NULL);
--> statement-breakpoint
CREATE TABLE questions (id TEXT PRIMARY KEY, lecture TEXT NOT NULL REFERENCES lectures(id), prompt TEXT NOT NULL, options TEXT NOT NULL, answer INTEGER NOT NULL, explanation TEXT NOT NULL, image_type TEXT);
--> statement-breakpoint
CREATE TABLE attempts (id TEXT PRIMARY KEY, content TEXT NOT NULL, expires INTEGER NOT NULL);
