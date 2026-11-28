-- Migration 0002: download audit detail

ALTER TABLE download_events ADD COLUMN reason TEXT;
ALTER TABLE download_events ADD COLUMN ip_source TEXT;
ALTER TABLE download_events ADD COLUMN method TEXT;
ALTER TABLE download_events ADD COLUMN protocol TEXT;
ALTER TABLE download_events ADD COLUMN accept_language TEXT;
ALTER TABLE download_events ADD COLUMN referer TEXT;
ALTER TABLE download_events ADD COLUMN device_type TEXT;
ALTER TABLE download_events ADD COLUMN os_name TEXT;
ALTER TABLE download_events ADD COLUMN os_version TEXT;
ALTER TABLE download_events ADD COLUMN client_name TEXT;
ALTER TABLE download_events ADD COLUMN client_version TEXT;
ALTER TABLE download_events ADD COLUMN browser_name TEXT;
ALTER TABLE download_events ADD COLUMN browser_version TEXT;
ALTER TABLE download_events ADD COLUMN request_id TEXT;
ALTER TABLE download_events ADD COLUMN extra_json TEXT;

CREATE INDEX IF NOT EXISTS ix_download_ip_hash ON download_events(ip_hash, created_at);
CREATE INDEX IF NOT EXISTS ix_download_status_time ON download_events(status, created_at);
CREATE INDEX IF NOT EXISTS ix_download_client ON download_events(client_name, created_at);
