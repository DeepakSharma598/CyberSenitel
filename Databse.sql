CREATE TYPE scan_type AS ENUM (
    'URL',
    'EMAIL',
    'QR'
);

CREATE TYPE scan_status AS ENUM (
    'SAFE',
    'SUSPICIOUS',
    'MALICIOUS'
);

CREATE TYPE report_status AS ENUM (
    'PENDING',
    'REVIEWED',
    'ACCEPTED',
    'REJECTED'
);

CREATE TABLE users (
    id SERIAL PRIMARY KEY,
    name VARCHAR(100) NOT NULL,
    email VARCHAR(255) UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE scans (
    id BIGSERIAL PRIMARY KEY,
    user_id INTEGER NOT NULL,
    scan_type scan_type NOT NULL,
    status scan_status NOT NULL,
    risk_score INTEGER NOT NULL CHECK (risk_score BETWEEN 0 AND 100),
    confidence NUMERIC(5,4) CHECK (confidence BETWEEN 0 AND 1),
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT fk_scans_user
        FOREIGN KEY (user_id)
        REFERENCES users(id)
        ON DELETE CASCADE
);

CREATE TABLE url_scans (
    id BIGSERIAL PRIMARY KEY,
    scan_id BIGINT UNIQUE NOT NULL,
    url TEXT NOT NULL,
    domain VARCHAR(255),
    probability NUMERIC(5,4) CHECK (probability BETWEEN 0 AND 1),

    CONSTRAINT fk_url_scan
        FOREIGN KEY (scan_id)
        REFERENCES scans(id)
        ON DELETE CASCADE
);

CREATE TABLE email_scans (
    id BIGSERIAL PRIMARY KEY,
    scan_id BIGINT UNIQUE NOT NULL,
    sender VARCHAR(255),
    subject TEXT,
    body TEXT,
    probability NUMERIC(5,4) CHECK (probability BETWEEN 0 AND 1),

    CONSTRAINT fk_email_scan
        FOREIGN KEY (scan_id)
        REFERENCES scans(id)
        ON DELETE CASCADE
);

CREATE TABLE qr_scans (
    id BIGSERIAL PRIMARY KEY,
    scan_id BIGINT UNIQUE NOT NULL,
    image_path TEXT,
    extracted_url TEXT,

    CONSTRAINT fk_qr_scan
        FOREIGN KEY (scan_id)
        REFERENCES scans(id)
        ON DELETE CASCADE
);

CREATE TABLE reports (
    id BIGSERIAL PRIMARY KEY,
    user_id INTEGER NOT NULL,
    url TEXT NOT NULL,
    reason TEXT,
    status report_status NOT NULL DEFAULT 'PENDING',
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT fk_report_user
        FOREIGN KEY (user_id)
        REFERENCES users(id)
        ON DELETE CASCADE
);

CREATE TABLE threat_intelligence (
    id BIGSERIAL PRIMARY KEY,
    url TEXT UNIQUE NOT NULL,
    threat_type VARCHAR(100) NOT NULL,
    source VARCHAR(100) NOT NULL,
    confidence NUMERIC(5,4) CHECK (confidence BETWEEN 0 AND 1),
    reported_by INTEGER,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT fk_threat_reporter
        FOREIGN KEY (reported_by)
        REFERENCES users(id)
        ON DELETE SET null
);

CREATE INDEX idx_scans_user_id
ON scans(user_id);

CREATE INDEX idx_scans_created_at
ON scans(created_at DESC);

CREATE INDEX idx_scans_status
ON scans(status);

CREATE INDEX idx_reports_user_id
ON reports(user_id);

CREATE INDEX idx_reports_created_at
ON reports(created_at DESC);

CREATE INDEX idx_threat_intelligence_url
ON threat_intelligence(url);

CREATE INDEX idx_threat_intelligence_type
ON threat_intelligence(threat_type);
