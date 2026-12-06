-- HomeMetric D1 schema
-- รันในแท็บ Console ของฐานข้อมูล D1 (หรือ wrangler d1 execute)

CREATE TABLE IF NOT EXISTS users (
  email      TEXT PRIMARY KEY,                 -- เก็บเป็นตัวพิมพ์เล็กเสมอ
  active     INTEGER NOT NULL DEFAULT 1,       -- 1 = ใช้งานได้, 0 = ระงับ
  is_admin   INTEGER NOT NULL DEFAULT 0,       -- 1 = ดูสถิติการใช้งานทั้งหมดได้
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
);

CREATE TABLE IF NOT EXISTS usage (
  email        TEXT NOT NULL,
  feature      TEXT NOT NULL,
  count        INTEGER NOT NULL DEFAULT 0,
  last_used_at TEXT NOT NULL,                  -- ISO 8601 UTC
  PRIMARY KEY (email, feature)
);
