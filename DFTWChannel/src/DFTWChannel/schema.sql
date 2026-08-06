PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;

-- 账号表
CREATE TABLE IF NOT EXISTS accounts (
    account_id INTEGER PRIMARY KEY AUTOINCREMENT,
    account_name TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_login_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- 角色表
CREATE TABLE IF NOT EXISTS characters (
    character_id INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id INTEGER NOT NULL,
    slot_index INTEGER NOT NULL,
    name TEXT NOT NULL UNIQUE COLLATE NOCASE,
    job INTEGER NOT NULL,
    grow_type INTEGER NOT NULL DEFAULT 0,
    level INTEGER NOT NULL DEFAULT 1,
    town_id INTEGER NOT NULL DEFAULT 1,
    area_id INTEGER NOT NULL DEFAULT 1,
    pos_x INTEGER NOT NULL DEFAULT 474,
    pos_y INTEGER NOT NULL DEFAULT 336,
    direction INTEGER NOT NULL DEFAULT 5,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(account_id) REFERENCES accounts(account_id) ON DELETE CASCADE,
    UNIQUE(account_id, slot_index)
);

CREATE INDEX IF NOT EXISTS ix_characters_account_slot
    ON characters(account_id, slot_index);

-- 角色物品表
CREATE TABLE IF NOT EXISTS character_items (
    item_uid INTEGER PRIMARY KEY AUTOINCREMENT,
    character_id INTEGER NOT NULL,
    list_type INTEGER NOT NULL,
    slot_index INTEGER NOT NULL CHECK(slot_index >= 0 AND slot_index <= 65535),
    item_id INTEGER NOT NULL CHECK(item_id > 0 AND item_id <= 65535),
    value INTEGER NOT NULL DEFAULT 1,
    attribute INTEGER NOT NULL DEFAULT 0,
    durability INTEGER NOT NULL DEFAULT 0,
    seal_flag INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(character_id) REFERENCES characters(character_id) ON DELETE CASCADE,
    UNIQUE(character_id, list_type, slot_index)
);

CREATE INDEX IF NOT EXISTS ix_character_items_character_list_slot
    ON character_items(character_id, list_type, slot_index);

-- 频道连接会话表
CREATE TABLE IF NOT EXISTS channel_sessions (
    session_id INTEGER PRIMARY KEY AUTOINCREMENT,
    connection_key TEXT NOT NULL,
    script_version INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_active_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
