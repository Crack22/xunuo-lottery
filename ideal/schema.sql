-- 服务器版核心表结构（PostgreSQL）
CREATE TABLE hosts (id BIGSERIAL PRIMARY KEY, forum TEXT, username TEXT, reputation INT DEFAULT 80, created_at TIMESTAMPTZ DEFAULT now(), UNIQUE(forum, username));
CREATE TABLE draws (
  id TEXT PRIMARY KEY, forum TEXT, topic_id BIGINT, topic_title TEXT, host_id BIGINT REFERENCES hosts(id),
  status TEXT CHECK(status IN ('pending','drawing','completed','failed')) DEFAULT 'pending',
  seed TEXT, seed_commitment TEXT, drand_round BIGINT, drand_randomness TEXT, drand_ok BOOLEAN,
  participants_hash TEXT, rules_hash TEXT, algorithm_version INT DEFAULT 1, participant_count INT DEFAULT 0,
  count INT, prize_desc TEXT, claim_deadline TIMESTAMPTZ,
  started_at TIMESTAMPTZ, completed_at TIMESTAMPTZ, created_at TIMESTAMPTZ DEFAULT now(),
  UNIQUE(forum, topic_id)
);
CREATE TABLE participants (
  draw_id TEXT REFERENCES draws(id), floor INT NOT NULL, username TEXT NOT NULL,
  excerpt TEXT, weight INT DEFAULT 1, PRIMARY KEY(draw_id, username)
);
CREATE TABLE winners (
  draw_id TEXT REFERENCES draws(id), username TEXT, floor INT, tier TEXT,
  status TEXT CHECK(status IN ('pending','claimed','expired','voided','replaced')),
  prize_enc TEXT, claimed_at TIMESTAMPTZ,
  backup_order INT, replaced_username TEXT,
  PRIMARY KEY(draw_id, username)
);
CREATE TABLE prize_pool (
  id BIGSERIAL PRIMARY KEY, host_id BIGINT, category TEXT, item_enc TEXT NOT NULL,
  status TEXT DEFAULT 'available' CHECK(status IN ('available','reserved','issued')),
  draw_id TEXT, created_at TIMESTAMPTZ DEFAULT now()
);
-- 审计流水只追加：应用账号只给 INSERT/SELECT，不给 UPDATE/DELETE
CREATE TABLE audit_log (id BIGSERIAL PRIMARY KEY, actor TEXT, action TEXT, target TEXT, detail JSONB, created_at TIMESTAMPTZ DEFAULT now());
CREATE TABLE notifications (id BIGSERIAL PRIMARY KEY, username TEXT, text TEXT, link TEXT, is_read BOOLEAN DEFAULT false, created_at TIMESTAMPTZ DEFAULT now());
