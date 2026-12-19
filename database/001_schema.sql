-- MySQL 8+, using InnoDB so room changes and draws are atomic.
CREATE TABLE IF NOT EXISTS rooms (
    code CHAR(10) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    title VARCHAR(80) NOT NULL,
    budget VARCHAR(60) NOT NULL DEFAULT '',
    exchange_date DATE NULL,
    rules VARCHAR(500) NOT NULL DEFAULT '',
    created_at DATETIME(3) NOT NULL,
    drawn BOOLEAN NOT NULL DEFAULT FALSE,
    PRIMARY KEY (code)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS participants (
    id CHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    room_code CHAR(10) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    token_hash CHAR(43) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    name VARCHAR(60) NOT NULL,
    wish VARCHAR(200) NOT NULL DEFAULT '',
    public_key JSON NOT NULL,
    key_backup JSON NULL,
    is_organizer BOOLEAN NOT NULL DEFAULT FALSE,
    playing BOOLEAN NOT NULL DEFAULT TRUE,
    position_no SMALLINT UNSIGNED NOT NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uniq_token_hash (token_hash),
    KEY idx_participants_room (room_code, position_no),
    CONSTRAINT fk_participants_room FOREIGN KEY (room_code) REFERENCES rooms(code) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Only encrypted envelopes. There is deliberately no recipient_id column.
CREATE TABLE IF NOT EXISTS secret_tickets (
    participant_id CHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    envelope JSON NOT NULL,
    PRIMARY KEY (participant_id),
    CONSTRAINT fk_ticket_participant FOREIGN KEY (participant_id) REFERENCES participants(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
