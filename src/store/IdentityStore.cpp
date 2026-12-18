#include "store/IdentityStore.h"
#include "core/Logger.h"
#include "core/WebUtil.h"
#include "core/Username.h"
#include "crypto/PasswordHash.h"
#include "crypto/Secrets.h"
#include "crypto/Totp.h"

#include <openssl/sha.h>

#include <algorithm>
#include <chrono>
#include <set>
#include <stdexcept>

namespace bsfchat::id {

namespace {

// Bump when a new migration step is appended to migrate_locked().
constexpr int kSchemaVersion = 3;

// How the three short-lived bearer values (login tokens, authorization codes,
// consent tokens) are stored: hashed like sessions, behind a prefix so the
// migration that hashes pre-existing rows can tell hashed from raw.
constexpr const char* kTransientKeyPrefix = "h1:";
std::string transient_key(const std::string& raw) {
    return std::string(kTransientKeyPrefix) + hash_token(raw);
}

// Backup codes carry ~47 bits of entropy and are checked one at a time against
// at most a handful of stored hashes, so a lighter KDF than the password one is
// appropriate; this keeps a redemption well under a second.
constexpr int kBackupCodeIterations = 100000;

// Marks a backup-code hash taken over normalize_backup_code() of the code
// (audit 3: case-insensitive, separators ignored). Entries without it were
// hashed over the exact code and are still compared exactly, so codes
// people printed before the change keep working.
constexpr const char* kNormalizedCodePrefix = "ci:";

nlohmann::json hash_backup_codes(const std::vector<std::string>& codes) {
    nlohmann::json hashed = nlohmann::json::array();
    for (const auto& code : codes) {
        hashed.push_back(std::string(kNormalizedCodePrefix) +
                         hash_password(bsfchat::normalize_backup_code(code), kBackupCodeIterations));
    }
    return hashed;
}

int64_t now_seconds() {
    return std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
}

struct StmtDeleter {
    void operator()(sqlite3_stmt* stmt) {
        if (stmt) sqlite3_finalize(stmt);
    }
};
using StmtPtr = std::unique_ptr<sqlite3_stmt, StmtDeleter>;

StmtPtr prepare(sqlite3* db, const std::string& sql) {
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db, sql.c_str(), -1, &stmt, nullptr) != SQLITE_OK) {
        throw std::runtime_error(std::string("SQL prepare error: ") + sqlite3_errmsg(db) + " [" + sql + "]");
    }
    return StmtPtr(stmt);
}

std::string col_text(sqlite3_stmt* stmt, int col) {
    auto ptr = sqlite3_column_text(stmt, col);
    return ptr ? reinterpret_cast<const char*>(ptr) : "";
}

void bind_text(sqlite3_stmt* stmt, int index, const std::string& value) {
    sqlite3_bind_text(stmt, index, value.c_str(), -1, SQLITE_TRANSIENT);
}

// RAII wrapper for a transaction. Rolls back if commit() is never called, so an
// exception thrown mid-way cannot leave a half-applied read-modify-write.
class Transaction {
public:
    explicit Transaction(sqlite3* db) : db_(db) {
        sqlite3_exec(db_, "BEGIN IMMEDIATE", nullptr, nullptr, nullptr);
    }
    ~Transaction() {
        if (!done_) sqlite3_exec(db_, "ROLLBACK", nullptr, nullptr, nullptr);
    }
    Transaction(const Transaction&) = delete;
    Transaction& operator=(const Transaction&) = delete;

    void commit() {
        if (!done_) {
            sqlite3_exec(db_, "COMMIT", nullptr, nullptr, nullptr);
            done_ = true;
        }
    }

private:
    sqlite3* db_;
    bool done_ = false;
};

} // namespace

IdentityStore::IdentityStore(const std::string& db_path) {
    if (sqlite3_open(db_path.c_str(), &db_) != SQLITE_OK) {
        throw std::runtime_error(std::string("Failed to open database: ") + sqlite3_errmsg(db_));
    }
    exec("PRAGMA journal_mode=WAL");
    exec("PRAGMA foreign_keys=ON");
    exec("PRAGMA busy_timeout=5000");
}

IdentityStore::~IdentityStore() {
    if (db_) sqlite3_close(db_);
}

void IdentityStore::exec(const std::string& sql) {
    char* err = nullptr;
    if (sqlite3_exec(db_, sql.c_str(), nullptr, nullptr, &err) != SQLITE_OK) {
        std::string msg = err ? err : "unknown error";
        sqlite3_free(err);
        throw std::runtime_error("SQL exec error: " + msg);
    }
}

void IdentityStore::initialize() {
    std::lock_guard lock(mutex_);

    exec(R"(
        CREATE TABLE IF NOT EXISTS accounts (
            id TEXT PRIMARY KEY,
            username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE,
            password_hash TEXT,
            display_name TEXT,
            avatar_url TEXT,
            is_admin BOOLEAN DEFAULT FALSE,
            created_at INTEGER NOT NULL,
            updated_at INTEGER NOT NULL
        )
    )");

    exec(R"(
        CREATE TABLE IF NOT EXISTS sso_links (
            account_id TEXT REFERENCES accounts(id),
            provider TEXT NOT NULL,
            provider_sub TEXT NOT NULL,
            email TEXT,
            created_at INTEGER NOT NULL,
            PRIMARY KEY (account_id, provider)
        )
    )");

    exec(R"(
        CREATE TABLE IF NOT EXISTS oauth_clients (
            client_id TEXT PRIMARY KEY,
            client_secret TEXT NOT NULL,
            name TEXT NOT NULL,
            redirect_uris TEXT NOT NULL,
            created_at INTEGER NOT NULL
        )
    )");

    exec(R"(
        CREATE TABLE IF NOT EXISTS auth_codes (
            code TEXT PRIMARY KEY,
            client_id TEXT NOT NULL,
            account_id TEXT NOT NULL,
            redirect_uri TEXT NOT NULL,
            scope TEXT,
            code_challenge TEXT,
            expires_at INTEGER NOT NULL,
            resource TEXT NOT NULL DEFAULT '',
            nonce TEXT NOT NULL DEFAULT ''
        )
    )");

    exec(R"(
        CREATE TABLE IF NOT EXISTS refresh_tokens (
            token TEXT PRIMARY KEY,
            client_id TEXT NOT NULL,
            account_id TEXT NOT NULL,
            scope TEXT,
            expires_at INTEGER NOT NULL
        )
    )");

    exec(R"(
        CREATE TABLE IF NOT EXISTS sessions (
            session_id TEXT PRIMARY KEY,
            account_id TEXT NOT NULL REFERENCES accounts(id),
            created_at INTEGER NOT NULL,
            expires_at INTEGER NOT NULL
        )
    )");

    exec(R"(
        CREATE TABLE IF NOT EXISTS user_totp (
            account_id TEXT PRIMARY KEY REFERENCES accounts(id),
            secret TEXT NOT NULL,
            enabled INTEGER NOT NULL DEFAULT 0,
            backup_codes TEXT,
            created_at INTEGER NOT NULL DEFAULT (strftime('%s','now'))
        )
    )");

    exec(R"(
        CREATE TABLE IF NOT EXISTS login_tokens (
            token TEXT PRIMARY KEY,
            account_id TEXT NOT NULL,
            expires_at INTEGER NOT NULL
        )
    )");

    exec(R"(
        CREATE TABLE IF NOT EXISTS server_memberships (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            account_id  TEXT NOT NULL REFERENCES accounts(id),
            server_url  TEXT NOT NULL,
            server_name TEXT NOT NULL DEFAULT '',
            joined_at   INTEGER NOT NULL DEFAULT (strftime('%s','now')),
            UNIQUE(account_id, server_url)
        )
    )");

    // Pending consent decisions for /authorize. Bound to the browser session
    // that was shown the prompt, which is what stops a third-party page from
    // driving the grant.
    exec(R"(
        CREATE TABLE IF NOT EXISTS consent_requests (
            token          TEXT PRIMARY KEY,
            session_id     TEXT NOT NULL,
            account_id     TEXT NOT NULL,
            client_id      TEXT NOT NULL,
            redirect_uri   TEXT NOT NULL,
            scope          TEXT NOT NULL DEFAULT '',
            state          TEXT NOT NULL DEFAULT '',
            code_challenge TEXT NOT NULL DEFAULT '',
            expires_at     INTEGER NOT NULL,
            resource       TEXT NOT NULL DEFAULT '',
            nonce          TEXT NOT NULL DEFAULT '',
            -- 0 while pending. An answered prompt is kept until it expires so
            -- that a resubmitted consent form can be told apart from a forged
            -- one; see consume_consent_request().
            consumed_at    INTEGER NOT NULL DEFAULT 0
        )
    )");

    exec("CREATE INDEX IF NOT EXISTS idx_accounts_username ON accounts(username)");
    exec("CREATE INDEX IF NOT EXISTS idx_sessions_account ON sessions(account_id)");
    exec("CREATE INDEX IF NOT EXISTS idx_refresh_tokens_account ON refresh_tokens(account_id)");
    exec("CREATE INDEX IF NOT EXISTS idx_server_memberships_account ON server_memberships(account_id)");

    migrate_locked();
}

bool IdentityStore::has_column_locked(const std::string& table, const std::string& column) {
    auto stmt = prepare(db_, "SELECT 1 FROM pragma_table_info(?) WHERE name = ?");
    bind_text(stmt.get(), 1, table);
    bind_text(stmt.get(), 2, column);
    return sqlite3_step(stmt.get()) == SQLITE_ROW;
}

void IdentityStore::migrate_locked() {
    auto log = get_logger();

    int version = 0;
    {
        auto stmt = prepare(db_, "PRAGMA user_version");
        if (sqlite3_step(stmt.get()) == SQLITE_ROW) {
            version = sqlite3_column_int(stmt.get(), 0);
        }
    }

    // Every step is written to be idempotent (guarded by has_column_locked)
    // so that a database whose user_version was lost or never set still
    // converges instead of throwing from prepare() on a missing column.

    // --- v1: separate credential kinds, and count 2FA attempts -------------
    if (version < 1) {
        if (!has_column_locked("sessions", "token_type")) {
            exec("ALTER TABLE sessions ADD COLUMN token_type TEXT NOT NULL DEFAULT 'session'");
            // Pre-existing rows are indistinguishable by name, but not by
            // lifetime: OIDC access tokens were always created with a 1 hour
            // TTL, browser sessions with 7 days. Reclassify accordingly so the
            // previously issued access tokens lose portal privileges too.
            exec("UPDATE sessions SET token_type = 'oidc_access' "
                 "WHERE expires_at - created_at <= 3600");
            log->info("Schema migration: classified existing sessions by credential type");
        }
        if (!has_column_locked("sessions", "scope")) {
            exec("ALTER TABLE sessions ADD COLUMN scope TEXT NOT NULL DEFAULT ''");
        }
        if (!has_column_locked("sessions", "client_id")) {
            exec("ALTER TABLE sessions ADD COLUMN client_id TEXT NOT NULL DEFAULT ''");
        }
        if (!has_column_locked("login_tokens", "attempts")) {
            exec("ALTER TABLE login_tokens ADD COLUMN attempts INTEGER NOT NULL DEFAULT 0");
        }

        exec("CREATE INDEX IF NOT EXISTS idx_sessions_type ON sessions(token_type)");

        // Hash any backup codes still stored in plaintext.
        std::vector<std::pair<std::string, std::string>> to_rehash;
        {
            auto stmt = prepare(db_, "SELECT account_id, backup_codes FROM user_totp");
            while (sqlite3_step(stmt.get()) == SQLITE_ROW) {
                to_rehash.emplace_back(col_text(stmt.get(), 0), col_text(stmt.get(), 1));
            }
        }
        for (const auto& [account_id, codes_json] : to_rehash) {
            nlohmann::json codes = nlohmann::json::parse(codes_json, nullptr, false);
            if (codes.is_discarded() || !codes.is_array()) continue;

            bool changed = false;
            nlohmann::json hashed = nlohmann::json::array();
            for (const auto& entry : codes) {
                if (!entry.is_string()) continue;
                auto value = entry.get<std::string>();
                if (value.rfind("$pbkdf2", 0) == 0 || value.rfind(kNormalizedCodePrefix, 0) == 0) {
                    hashed.push_back(value); // already hashed
                } else {
                    hashed.push_back(hash_password(value, kBackupCodeIterations));
                    changed = true;
                }
            }
            if (!changed) continue;

            auto upd = prepare(db_, "UPDATE user_totp SET backup_codes = ? WHERE account_id = ?");
            bind_text(upd.get(), 1, hashed.dump());
            bind_text(upd.get(), 2, account_id);
            sqlite3_step(upd.get());
            log->info("Schema migration: hashed backup codes for account {}", account_id);
        }

        exec("PRAGMA user_version = 1");
        log->info("Identity database schema migrated to version 1");
    }

    // --- v2: bind a grant to the chat server it is for, and carry a nonce ---
    //
    // Identity audit 2026-09, finding C1: every id_token was audienced to the
    // desktop client_id, so one token signed its holder in at EVERY chat
    // server. The authorization request now names the server (RFC 8707
    // `resource`) and the id_token is audienced to it; both rows that carry
    // a grant from /authorize to /token have to carry that, and the nonce.
    // Both tables hold rows that live five minutes, so nothing is backfilled:
    // a pending grant from before the upgrade simply has no resource, and
    // gets the legacy audience that upgraded chat servers refuse.
    //
    // The column checks run whatever user_version says (they are cheap and
    // guarded): before the two audit branches were integrated,
    // fix/security-audit-2026-09 ALSO called its migration "v2", so a
    // development database that ran that branch says user_version = 2 but
    // has no resource/nonce columns. Keying this step on the version alone
    // would skip it there and every /authorize would then fail in prepare().
    {
        for (const char* table : {"auth_codes", "consent_requests"}) {
            if (!has_column_locked(table, "resource")) {
                exec(std::string("ALTER TABLE ") + table +
                     " ADD COLUMN resource TEXT NOT NULL DEFAULT ''");
            }
            if (!has_column_locked(table, "nonce")) {
                exec(std::string("ALTER TABLE ") + table +
                     " ADD COLUMN nonce TEXT NOT NULL DEFAULT ''");
            }
        }
        if (version < 2) {
            exec("PRAGMA user_version = 2");
            log->info("Identity database schema migrated to version 2");
        }
    }

    // --- consent_requests.consumed_at ---------------------------------------
    //
    // Guarded by the column rather than by user_version, for exactly the
    // reason spelled out above: the version numbers on this table have been
    // reused across branches once already. Cheap, additive, and every row it
    // touches lives five minutes, so no backfill is needed — a prompt pending
    // across the upgrade simply starts life unanswered, which it is.
    if (!has_column_locked("consent_requests", "consumed_at")) {
        exec("ALTER TABLE consent_requests ADD COLUMN consumed_at INTEGER NOT NULL DEFAULT 0");
    }

    // --- v3: security audit 2026-09 ------------------------------------------
    // Disabled accounts (H1), username skeletons (H3), TOTP replay (M2),
    // refresh-token families with an absolute lifetime (H4/L4), and no bearer
    // credential or client secret stored in the clear (L5).
    //
    // Written as "v2" on fix/security-audit-2026-09 and renumbered to v3 when
    // it was integrated after the audience-binding v2 above (C1); the two
    // touch different columns. C1's resource/nonce columns on auth_codes and
    // consent_requests are not secrets (a public server URL and a nonce that
    // is echoed into the id_token), and the consent_requests rehash below
    // rewrites session_id only, by value, so it leaves them intact.
    //
    // One transaction, so a failure part-way leaves the database at v2 rather
    // than half-hashed. Every step is additive; no row is dropped. Existing
    // sessions and refresh tokens keep working, because lookups hash the
    // presented value and the rows are hashed here to match.
    if (version < 3) {
        Transaction txn(db_);

        // Hashing is not idempotent, so it is tied to a column this same step
        // creates rather than to user_version alone: a database whose
        // user_version was lost must not have its tokens hashed twice (which
        // would sign everybody out). Still the right marker at v3: nothing
        // in v1 or v2 creates refresh_tokens.family_id, and a database that
        // ran the pre-integration "v2" of this step (user_version 2, family_id
        // present) re-enters here and correctly skips the hashing.
        const bool hash_credentials = !has_column_locked("refresh_tokens", "family_id");

        if (!has_column_locked("accounts", "disabled_at")) {
            exec("ALTER TABLE accounts ADD COLUMN disabled_at INTEGER NOT NULL DEFAULT 0");
        }
        if (!has_column_locked("accounts", "username_skeleton")) {
            exec("ALTER TABLE accounts ADD COLUMN username_skeleton TEXT NOT NULL DEFAULT ''");
        }
        {
            std::vector<std::pair<std::string, std::string>> rows;
            auto stmt = prepare(db_, "SELECT id, username FROM accounts WHERE username_skeleton = ''");
            while (sqlite3_step(stmt.get()) == SQLITE_ROW) {
                rows.emplace_back(col_text(stmt.get(), 0), username_skeleton(col_text(stmt.get(), 1)));
            }
            auto upd = prepare(db_, "UPDATE accounts SET username_skeleton = ? WHERE id = ?");
            for (const auto& [id, skeleton] : rows) {
                sqlite3_reset(upd.get());
                bind_text(upd.get(), 1, skeleton);
                bind_text(upd.get(), 2, id);
                sqlite3_step(upd.get());
            }
        }
        exec("CREATE INDEX IF NOT EXISTS idx_accounts_username_skeleton ON accounts(username_skeleton)");
        {
            // Pre-policy lookalikes are left alone (refusing an existing
            // user's login would be worse), but the operator should know.
            auto stmt = prepare(db_,
                "SELECT COUNT(*) FROM (SELECT username_skeleton FROM accounts "
                "GROUP BY username_skeleton HAVING COUNT(*) > 1)");
            if (sqlite3_step(stmt.get()) == SQLITE_ROW && sqlite3_column_int(stmt.get(), 0) > 0) {
                log->warn("Schema migration: {} group(s) of existing usernames are confusable with "
                          "each other; they keep working, new lookalikes are refused",
                          sqlite3_column_int(stmt.get(), 0));
            }
        }

        if (!has_column_locked("user_totp", "last_step")) {
            exec("ALTER TABLE user_totp ADD COLUMN last_step INTEGER NOT NULL DEFAULT 0");
        }

        if (!has_column_locked("refresh_tokens", "family_id")) {
            exec("ALTER TABLE refresh_tokens ADD COLUMN family_id TEXT NOT NULL DEFAULT ''");
        }
        if (!has_column_locked("refresh_tokens", "family_expires_at")) {
            exec("ALTER TABLE refresh_tokens ADD COLUMN family_expires_at INTEGER NOT NULL DEFAULT 0");
        }
        if (!has_column_locked("refresh_tokens", "created_at")) {
            exec("ALTER TABLE refresh_tokens ADD COLUMN created_at INTEGER NOT NULL DEFAULT 0");
        }
        if (!has_column_locked("refresh_tokens", "replaced_at")) {
            exec("ALTER TABLE refresh_tokens ADD COLUMN replaced_at INTEGER NOT NULL DEFAULT 0");
        }
        // Every pre-existing token is its own family. Its absolute expiry is
        // its current expiry plus 60 days: the 90-day default less the 30 it
        // was last issued with, so nobody is signed out by the upgrade and no
        // token in circulation lives past about 90 days from now.
        exec("UPDATE refresh_tokens SET family_id = lower(hex(randomblob(16))) WHERE family_id = ''");
        exec("UPDATE refresh_tokens SET family_expires_at = expires_at + 5184000 WHERE family_expires_at = 0");
        exec("UPDATE refresh_tokens SET created_at = expires_at - 2592000 WHERE created_at = 0");
        exec("CREATE INDEX IF NOT EXISTS idx_refresh_tokens_family ON refresh_tokens(family_id)");

        if (hash_credentials) {
            const auto rehash = [&](const char* table, const char* column) {
                std::vector<std::string> values;
                {
                    auto stmt = prepare(db_, std::string("SELECT ") + column + " FROM " + table);
                    while (sqlite3_step(stmt.get()) == SQLITE_ROW) values.push_back(col_text(stmt.get(), 0));
                }
                auto upd = prepare(db_, std::string("UPDATE ") + table + " SET " + column +
                                            " = ? WHERE " + column + " = ?");
                for (const auto& v : values) {
                    sqlite3_reset(upd.get());
                    bind_text(upd.get(), 1, hash_token(v));
                    bind_text(upd.get(), 2, v);
                    sqlite3_step(upd.get());
                }
                log->info("Schema migration: hashed {} {}.{} value(s) at rest", values.size(), table, column);
            };
            rehash("sessions", "session_id");
            rehash("refresh_tokens", "token");
            rehash("consent_requests", "session_id");
        }

        // Client secrets carry their own prefix, so this is idempotent alone.
        {
            std::vector<std::pair<std::string, std::string>> rows;
            auto stmt = prepare(db_, "SELECT client_id, client_secret FROM oauth_clients");
            while (sqlite3_step(stmt.get()) == SQLITE_ROW) {
                auto secret = col_text(stmt.get(), 1);
                if (secret.empty() || secret.rfind(kClientSecretHashPrefix, 0) == 0) continue;
                rows.emplace_back(col_text(stmt.get(), 0), hash_client_secret(secret));
            }
            auto upd = prepare(db_, "UPDATE oauth_clients SET client_secret = ? WHERE client_id = ?");
            for (const auto& [id, hashed] : rows) {
                sqlite3_reset(upd.get());
                bind_text(upd.get(), 1, hashed);
                bind_text(upd.get(), 2, id);
                sqlite3_step(upd.get());
            }
            if (!rows.empty()) log->info("Schema migration: hashed {} OAuth client secret(s)", rows.size());
        }

        exec("PRAGMA user_version = 3");
        txn.commit();
        log->info("Identity database schema migrated to version {}", kSchemaVersion);
    }

    // --- short-lived bearer values, hashed at rest (L5, completed) -----------
    // v3 hashed sessions, refresh tokens and client secrets but left three
    // tables holding raw bearer values: login_tokens (a password already
    // proven, waiting on the second factor), auth_codes and consent_requests.
    // A copy of identity.db — a backup — carried them live. They are now
    // stored as transient_key(), whose "h1:" prefix is what makes this pass
    // idempotent: raw values are 64 hex characters, the same shape as a bare
    // SHA-256, so without a marker a second run could not tell what it had
    // already done. Unconditional rather than versioned, like the column
    // checks above: the tables are tiny and the pass is a no-op once done.
    // Rows are rewritten, not dropped, so a sign-in in flight across the
    // upgrade still completes.
    {
        Transaction txn(db_);
        for (const auto& [table, column] :
             {std::pair{"auth_codes", "code"}, std::pair{"login_tokens", "token"},
              std::pair{"consent_requests", "token"}}) {
            std::vector<std::string> values;
            {
                auto stmt = prepare(db_, std::string("SELECT ") + column + " FROM " + table +
                                             " WHERE substr(" + column + ", 1, 3) != '" +
                                             kTransientKeyPrefix + "'");
                while (sqlite3_step(stmt.get()) == SQLITE_ROW) values.push_back(col_text(stmt.get(), 0));
            }
            auto upd = prepare(db_, std::string("UPDATE ") + table + " SET " + column +
                                        " = ? WHERE " + column + " = ?");
            for (const auto& v : values) {
                sqlite3_reset(upd.get());
                bind_text(upd.get(), 1, transient_key(v));
                bind_text(upd.get(), 2, v);
                sqlite3_step(upd.get());
            }
            if (!values.empty()) {
                log->info("Schema migration: hashed {} {}.{} value(s) at rest", values.size(), table,
                          column);
            }
        }
        txn.commit();
    }

    // --- audit 2026-11-15: I-1, I-9, I-16, I-12 -----------------------------
    // Additive columns, guarded by the column like consumed_at above, so no
    // user_version bump is needed and a re-run is a no-op.
    //
    // server_memberships.consented_at (I-1): non-zero once the user approved
    // a first-party sign-in to that server on the consent page. Only such
    // rows let a refresh token mint a token for the server. Not backfilled:
    // an existing row may have been written by any first-party access token,
    // so it proves nothing; the first sign-in to it after the upgrade goes
    // through the browser once, as every sign-in did before.
    if (!has_column_locked("server_memberships", "consented_at")) {
        exec("ALTER TABLE server_memberships ADD COLUMN consented_at INTEGER NOT NULL DEFAULT 0");
    }
    // auth_codes.redeemed_at / family_id / access_token (I-9): a redeemed
    // code is kept until it expires, with what it was exchanged for, so a
    // replay can revoke those tokens (RFC 6749 4.1.2).
    if (!has_column_locked("auth_codes", "redeemed_at")) {
        exec("ALTER TABLE auth_codes ADD COLUMN redeemed_at INTEGER NOT NULL DEFAULT 0");
    }
    if (!has_column_locked("auth_codes", "family_id")) {
        exec("ALTER TABLE auth_codes ADD COLUMN family_id TEXT NOT NULL DEFAULT ''");
    }
    if (!has_column_locked("auth_codes", "access_token")) {
        exec("ALTER TABLE auth_codes ADD COLUMN access_token TEXT NOT NULL DEFAULT ''");
    }
    // refresh_tokens.replaced_by / grace_used (I-16): which token replaced
    // this one, so a retry inside the grace window can be told apart from a
    // replay of an older generation, and whether the retry was already used.
    if (!has_column_locked("refresh_tokens", "replaced_by")) {
        exec("ALTER TABLE refresh_tokens ADD COLUMN replaced_by TEXT NOT NULL DEFAULT ''");
    }
    if (!has_column_locked("refresh_tokens", "grace_used")) {
        exec("ALTER TABLE refresh_tokens ADD COLUMN grace_used INTEGER NOT NULL DEFAULT 0");
    }

    // --- audit 2026-11-18 (I2) ----------------------------------------------
    // refresh_tokens.successor_sealed (I2-1): the successor of a retired
    // token, sealed under a key only that token's raw value opens, so a
    // retry inside the grace window is answered with the same successor
    // instead of a second live chain. grace_used is no longer read. Rows
    // retired before the upgrade have none; their retry replaces the unused
    // successor instead (see rotate_refresh_token()).
    if (!has_column_locked("refresh_tokens", "successor_sealed")) {
        exec("ALTER TABLE refresh_tokens ADD COLUMN successor_sealed TEXT NOT NULL DEFAULT ''");
    }
    // sessions.family_id (I2-4): the grant an access token came from, so a
    // replayed code or refresh token ends the access tokens of that grant
    // too, including those minted by refreshes. Empty on older rows; they
    // expire within the hour anyway.
    if (!has_column_locked("sessions", "family_id")) {
        exec("ALTER TABLE sessions ADD COLUMN family_id TEXT NOT NULL DEFAULT ''");
    }
    exec("CREATE INDEX IF NOT EXISTS idx_sessions_family ON sessions(family_id)");
    // family_consents (I2-2): which chat servers a refresh family may mint
    // sign-in tokens for — the server its authorization-code sign-in named,
    // plus those it inherited from the grant the app held before. Nothing is
    // backfilled from server_memberships.consented_at: an account-level
    // consent says nothing about which grant it was given to, and carrying it
    // into every family is the bug. After the upgrade each app grant asks
    // once per server in the browser (invalid_target, which the app already
    // answers with /authorize).
    exec(R"(
        CREATE TABLE IF NOT EXISTS family_consents (
            family_id    TEXT NOT NULL,
            server_url   TEXT NOT NULL,
            consented_at INTEGER NOT NULL,
            PRIMARY KEY (family_id, server_url)
        )
    )");
    // accounts.deleted_at (I-12): a deleted account's tombstone. See
    // delete_account().
    if (!has_column_locked("accounts", "deleted_at")) {
        exec("ALTER TABLE accounts ADD COLUMN deleted_at INTEGER NOT NULL DEFAULT 0");
    }

    // --- audit 3 (2026-11-19) ------------------------------------------------
    // sessions.device / ip: what the session list shows so a person can tell
    // their sessions apart. Empty on older rows ("Unknown browser").
    if (!has_column_locked("sessions", "device")) {
        exec("ALTER TABLE sessions ADD COLUMN device TEXT NOT NULL DEFAULT ''");
    }
    if (!has_column_locked("sessions", "ip")) {
        exec("ALTER TABLE sessions ADD COLUMN ip TEXT NOT NULL DEFAULT ''");
    }
}

// Accounts

namespace {

constexpr const char* kAccountColumns =
    "SELECT id, username, email, password_hash, display_name, avatar_url, is_admin, created_at, "
    "updated_at, disabled_at, deleted_at FROM accounts ";

Account read_account_row(sqlite3_stmt* stmt) {
    Account a;
    a.id = col_text(stmt, 0);
    a.username = col_text(stmt, 1);
    a.email = col_text(stmt, 2);
    a.password_hash = col_text(stmt, 3);
    a.display_name = col_text(stmt, 4);
    a.avatar_url = col_text(stmt, 5);
    a.is_admin = sqlite3_column_int(stmt, 6) != 0;
    a.created_at = sqlite3_column_int64(stmt, 7);
    a.updated_at = sqlite3_column_int64(stmt, 8);
    a.disabled_at = sqlite3_column_int64(stmt, 9);
    a.deleted_at = sqlite3_column_int64(stmt, 10);
    return a;
}

// Appended to credential lookups so a disabled account's rows resolve to
// nothing even if something were to survive disable_account()'s purge.
std::string account_enabled(const char* table) {
    return std::string(" AND NOT EXISTS (SELECT 1 FROM accounts a WHERE a.id = ") + table +
           ".account_id AND a.disabled_at != 0)";
}

} // namespace

bool IdentityStore::create_account(const Account& account) {
    std::lock_guard lock(mutex_);
    auto stmt = prepare(db_,
        "INSERT OR IGNORE INTO accounts (id, username, email, password_hash, display_name, avatar_url, is_admin, "
        "created_at, updated_at, username_skeleton) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)");
    sqlite3_bind_text(stmt.get(), 1, account.id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt.get(), 2, account.username.c_str(), -1, SQLITE_TRANSIENT);
    if (account.email.empty()) {
        sqlite3_bind_null(stmt.get(), 3);
    } else {
        sqlite3_bind_text(stmt.get(), 3, account.email.c_str(), -1, SQLITE_TRANSIENT);
    }
    sqlite3_bind_text(stmt.get(), 4, account.password_hash.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt.get(), 5, account.display_name.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt.get(), 6, account.avatar_url.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(stmt.get(), 7, account.is_admin ? 1 : 0);
    sqlite3_bind_int64(stmt.get(), 8, account.created_at);
    sqlite3_bind_int64(stmt.get(), 9, account.updated_at);
    bind_text(stmt.get(), 10, username_skeleton(account.username));
    return sqlite3_step(stmt.get()) == SQLITE_DONE && sqlite3_changes(db_) > 0;
}

std::optional<Account> IdentityStore::get_account_by_id(const std::string& id) {
    std::lock_guard lock(mutex_);
    auto stmt = prepare(db_, std::string(kAccountColumns) + "WHERE id = ?");
    bind_text(stmt.get(), 1, id);
    if (sqlite3_step(stmt.get()) == SQLITE_ROW) return read_account_row(stmt.get());
    return std::nullopt;
}

std::optional<Account> IdentityStore::get_account_by_username(const std::string& username) {
    std::lock_guard lock(mutex_);
    auto stmt = prepare(db_, std::string(kAccountColumns) + "WHERE username = ?");
    bind_text(stmt.get(), 1, username);
    if (sqlite3_step(stmt.get()) == SQLITE_ROW) return read_account_row(stmt.get());
    return std::nullopt;
}

std::optional<std::string> IdentityStore::find_account_by_username_skeleton(const std::string& skeleton) {
    if (skeleton.empty()) return std::nullopt;
    std::lock_guard lock(mutex_);
    auto stmt = prepare(db_, "SELECT id FROM accounts WHERE username_skeleton = ? LIMIT 1");
    bind_text(stmt.get(), 1, skeleton);
    if (sqlite3_step(stmt.get()) == SQLITE_ROW) return col_text(stmt.get(), 0);
    return std::nullopt;
}

bool IdentityStore::email_in_use(const std::string& email, const std::string& except_account_id) {
    if (email.empty()) return false;
    std::lock_guard lock(mutex_);
    // Case-insensitive (audit 3): Alice@Example.com and alice@example.com
    // are one mailbox in practice. Compared with lower() rather than by
    // changing the UNIQUE constraint, so existing rows that differ only in
    // case keep working; only new writes are held to it.
    auto stmt = prepare(db_, "SELECT 1 FROM accounts WHERE lower(email) = lower(?) AND id != ?");
    bind_text(stmt.get(), 1, email);
    bind_text(stmt.get(), 2, except_account_id);
    return sqlite3_step(stmt.get()) == SQLITE_ROW;
}

bool IdentityStore::update_account(const Account& account) {
    std::lock_guard lock(mutex_);
    auto stmt = prepare(db_,
        "UPDATE accounts SET display_name = ?, avatar_url = ?, email = ?, updated_at = ? WHERE id = ?");
    sqlite3_bind_text(stmt.get(), 1, account.display_name.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt.get(), 2, account.avatar_url.c_str(), -1, SQLITE_TRANSIENT);
    if (account.email.empty()) {
        sqlite3_bind_null(stmt.get(), 3);
    } else {
        sqlite3_bind_text(stmt.get(), 3, account.email.c_str(), -1, SQLITE_TRANSIENT);
    }
    sqlite3_bind_int64(stmt.get(), 4, account.updated_at);
    sqlite3_bind_text(stmt.get(), 5, account.id.c_str(), -1, SQLITE_TRANSIENT);
    return sqlite3_step(stmt.get()) == SQLITE_DONE && sqlite3_changes(db_) > 0;
}

bool IdentityStore::update_password_hash(const std::string& id, const std::string& password_hash) {
    std::lock_guard lock(mutex_);
    auto stmt = prepare(db_,
        "UPDATE accounts SET password_hash = ?, updated_at = ? WHERE id = ? AND deleted_at = 0");
    bind_text(stmt.get(), 1, password_hash);
    sqlite3_bind_int64(stmt.get(), 2, now_seconds());
    bind_text(stmt.get(), 3, id);
    return sqlite3_step(stmt.get()) == SQLITE_DONE && sqlite3_changes(db_) > 0;
}

namespace {

// Matches anything when ?1 is empty. instr(), not LIKE: a '%' or '_' typed
// into the search is just a character.
constexpr const char* kAccountSearch =
    "WHERE (?1 = '' OR instr(lower(username), lower(?1)) > 0 "
    "OR instr(lower(IFNULL(email, '')), lower(?1)) > 0 "
    "OR instr(lower(IFNULL(display_name, '')), lower(?1)) > 0) ";

} // namespace

std::vector<Account> IdentityStore::list_accounts(int limit, int offset, const std::string& search) {
    std::lock_guard lock(mutex_);
    // id breaks ties, so paging neither repeats nor skips accounts created in
    // the same second.
    auto stmt = prepare(db_, std::string(kAccountColumns) + kAccountSearch +
                                 "ORDER BY created_at DESC, id LIMIT ?2 OFFSET ?3");
    bind_text(stmt.get(), 1, search);
    sqlite3_bind_int(stmt.get(), 2, limit);
    sqlite3_bind_int(stmt.get(), 3, offset);

    std::vector<Account> accounts;
    while (sqlite3_step(stmt.get()) == SQLITE_ROW) {
        accounts.push_back(read_account_row(stmt.get()));
    }
    return accounts;
}

int64_t IdentityStore::count_accounts(const std::string& search) {
    std::lock_guard lock(mutex_);
    auto stmt = prepare(db_, std::string("SELECT COUNT(*) FROM accounts ") + kAccountSearch);
    bind_text(stmt.get(), 1, search);
    return sqlite3_step(stmt.get()) == SQLITE_ROW ? sqlite3_column_int64(stmt.get(), 0) : 0;
}

int IdentityStore::revoke_credentials_locked(const std::string& account_id, const std::string& keep_hash) {
    int ended = 0;
    const auto run = [&](const char* sql, bool with_keep) {
        auto stmt = prepare(db_, sql);
        bind_text(stmt.get(), 1, account_id);
        if (with_keep) bind_text(stmt.get(), 2, keep_hash);
        sqlite3_step(stmt.get());
        return sqlite3_changes(db_);
    };
    {
        // Counted before deleting: the user-facing number is browser sessions
        // and refresh-token families, not access tokens or rotated-out rows.
        auto stmt = prepare(db_,
            "SELECT (SELECT COUNT(*) FROM sessions WHERE account_id = ?1 AND token_type = ?2 "
            "AND session_id != ?3) + "
            "(SELECT COUNT(DISTINCT family_id) FROM refresh_tokens WHERE account_id = ?1 AND replaced_at = 0)");
        bind_text(stmt.get(), 1, account_id);
        bind_text(stmt.get(), 2, token_type::kBrowserSession);
        bind_text(stmt.get(), 3, keep_hash);
        if (sqlite3_step(stmt.get()) == SQLITE_ROW) ended = sqlite3_column_int(stmt.get(), 0);
    }
    run("DELETE FROM sessions WHERE account_id = ? AND session_id != ?", true);
    run("DELETE FROM refresh_tokens WHERE account_id = ?", false);
    // A code issued before the change could otherwise still be redeemed for
    // a fresh refresh token afterwards.
    run("DELETE FROM auth_codes WHERE account_id = ?", false);
    run("DELETE FROM login_tokens WHERE account_id = ?", false);
    run("DELETE FROM consent_requests WHERE account_id = ? AND session_id != ?", true);
    return ended;
}

bool IdentityStore::disable_account(const std::string& id) {
    std::lock_guard lock(mutex_);
    Transaction txn(db_);
    // The password hash is kept so that re-enabling restores the account as
    // it was. Nothing authenticates a disabled account: login refuses it and
    // every credential lookup filters it out.
    auto stmt = prepare(db_,
        "UPDATE accounts SET disabled_at = CASE WHEN disabled_at = 0 THEN ?1 ELSE disabled_at END, "
        "updated_at = ?1 WHERE id = ?2");
    sqlite3_bind_int64(stmt.get(), 1, now_seconds());
    bind_text(stmt.get(), 2, id);
    if (sqlite3_step(stmt.get()) != SQLITE_DONE || sqlite3_changes(db_) == 0) return false;
    revoke_credentials_locked(id, "");
    txn.commit();
    return true;
}

bool IdentityStore::is_last_admin_locked(const std::string& id) {
    auto stmt = prepare(db_,
        "SELECT is_admin, (SELECT COUNT(*) FROM accounts WHERE id != ?1 AND is_admin != 0 "
        "AND deleted_at = 0 AND disabled_at = 0) FROM accounts WHERE id = ?1");
    bind_text(stmt.get(), 1, id);
    if (sqlite3_step(stmt.get()) != SQLITE_ROW) return false;
    return sqlite3_column_int(stmt.get(), 0) != 0 && sqlite3_column_int64(stmt.get(), 1) == 0;
}

bool IdentityStore::is_last_admin(const std::string& id) {
    std::lock_guard lock(mutex_);
    return is_last_admin_locked(id);
}

IdentityStore::SetAdminResult IdentityStore::set_admin(const std::string& id, bool admin) {
    std::lock_guard lock(mutex_);
    Transaction txn(db_);
    int is_admin = 0;
    {
        auto stmt = prepare(db_, "SELECT is_admin, deleted_at FROM accounts WHERE id = ?");
        bind_text(stmt.get(), 1, id);
        if (sqlite3_step(stmt.get()) != SQLITE_ROW) return SetAdminResult::NoSuchAccount;
        is_admin = sqlite3_column_int(stmt.get(), 0) != 0 ? 1 : 0;
        if (admin && sqlite3_column_int64(stmt.get(), 1) != 0) return SetAdminResult::Deleted;
    }
    if ((is_admin != 0) == admin) return SetAdminResult::Unchanged;
    if (!admin && is_last_admin_locked(id)) return SetAdminResult::LastAdmin;
    auto upd = prepare(db_, "UPDATE accounts SET is_admin = ?, updated_at = ? WHERE id = ?");
    sqlite3_bind_int(upd.get(), 1, admin ? 1 : 0);
    sqlite3_bind_int64(upd.get(), 2, now_seconds());
    bind_text(upd.get(), 3, id);
    if (sqlite3_step(upd.get()) != SQLITE_DONE) return SetAdminResult::NoSuchAccount;
    txn.commit();
    return SetAdminResult::Changed;
}

bool IdentityStore::promote_if_first_account(const std::string& id) {
    std::lock_guard lock(mutex_);
    // "First" by insertion order (rowid), so a deployment that already has
    // accounts but no administrator does not hand admin to its next sign-up;
    // it is the operator's call (--grant-admin). Tombstones keep their rows,
    // so a deleted first account still counts as the first.
    auto stmt = prepare(db_,
        "UPDATE accounts SET is_admin = 1 WHERE id = ?1 "
        "AND id = (SELECT id FROM accounts ORDER BY rowid ASC LIMIT 1) "
        "AND NOT EXISTS (SELECT 1 FROM accounts WHERE is_admin != 0)");
    bind_text(stmt.get(), 1, id);
    return sqlite3_step(stmt.get()) == SQLITE_DONE && sqlite3_changes(db_) > 0;
}

IdentityStore::DeleteAccountResult IdentityStore::delete_account(const std::string& id) {
    std::lock_guard lock(mutex_);
    Transaction txn(db_);
    // Audit I2-4: never the last administrator. Nobody could then disable
    // an abusive account or register a client, short of editing the
    // database by hand.
    if (is_last_admin_locked(id)) return DeleteAccountResult::LastAdmin;
    // The username and its skeleton stay, which is the point of a tombstone:
    // a freed name could be registered by someone else and, on every chat
    // server that still shows the old owner's messages under it, read as
    // them. The email is released (NULL), so it may be used again.
    auto stmt = prepare(db_,
        "UPDATE accounts SET email = NULL, password_hash = '', display_name = '', avatar_url = '', "
        "is_admin = 0, disabled_at = CASE WHEN disabled_at = 0 THEN ?1 ELSE disabled_at END, "
        "deleted_at = ?1, updated_at = ?1 WHERE id = ?2 AND deleted_at = 0");
    sqlite3_bind_int64(stmt.get(), 1, now_seconds());
    bind_text(stmt.get(), 2, id);
    if (sqlite3_step(stmt.get()) != SQLITE_DONE || sqlite3_changes(db_) == 0) {
        return DeleteAccountResult::NoSuchAccount;
    }
    revoke_credentials_locked(id, "");
    for (const char* table : {"user_totp", "sso_links", "server_memberships", "consent_requests"}) {
        auto del = prepare(db_, std::string("DELETE FROM ") + table + " WHERE account_id = ?");
        bind_text(del.get(), 1, id);
        sqlite3_step(del.get());
    }
    txn.commit();
    return DeleteAccountResult::Deleted;
}

bool IdentityStore::enable_account(const std::string& id) {
    std::lock_guard lock(mutex_);
    // Never a deleted account: it has no password left and must stay gone.
    auto stmt = prepare(db_,
        "UPDATE accounts SET disabled_at = 0, updated_at = ? WHERE id = ? AND deleted_at = 0");
    sqlite3_bind_int64(stmt.get(), 1, now_seconds());
    bind_text(stmt.get(), 2, id);
    return sqlite3_step(stmt.get()) == SQLITE_DONE && sqlite3_changes(db_) > 0;
}

int IdentityStore::revoke_account_credentials(const std::string& account_id,
                                              const std::string& keep_session_id) {
    std::lock_guard lock(mutex_);
    Transaction txn(db_);
    // An empty keep value must not match anything; a hash never equals "".
    auto ended = revoke_credentials_locked(account_id,
                                           keep_session_id.empty() ? "" : hash_token(keep_session_id));
    txn.commit();
    return ended;
}

// OAuth clients

bool IdentityStore::create_oauth_client(const OAuthClient& client) {
    std::lock_guard lock(mutex_);
    auto stmt = prepare(db_,
        "INSERT OR IGNORE INTO oauth_clients (client_id, client_secret, name, redirect_uris, created_at) "
        "VALUES (?, ?, ?, ?, ?)");
    sqlite3_bind_text(stmt.get(), 1, client.client_id.c_str(), -1, SQLITE_TRANSIENT);
    // Only the digest is kept (security audit L5); the plaintext is shown to
    // the admin once, in the creation response, and never again.
    const bool already_hashed = client.client_secret.rfind(kClientSecretHashPrefix, 0) == 0;
    bind_text(stmt.get(), 2, client.client_secret.empty() || already_hashed
                                 ? client.client_secret
                                 : hash_client_secret(client.client_secret));
    sqlite3_bind_text(stmt.get(), 3, client.name.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt.get(), 4, client.redirect_uris.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(stmt.get(), 5, client.created_at);
    return sqlite3_step(stmt.get()) == SQLITE_DONE && sqlite3_changes(db_) > 0;
}

std::optional<OAuthClient> IdentityStore::get_oauth_client(const std::string& client_id) {
    std::lock_guard lock(mutex_);
    auto stmt = prepare(db_,
        "SELECT client_id, client_secret, name, redirect_uris, created_at FROM oauth_clients WHERE client_id = ?");
    sqlite3_bind_text(stmt.get(), 1, client_id.c_str(), -1, SQLITE_TRANSIENT);
    if (sqlite3_step(stmt.get()) == SQLITE_ROW) {
        OAuthClient c;
        c.client_id = col_text(stmt.get(), 0);
        c.client_secret = col_text(stmt.get(), 1);
        c.name = col_text(stmt.get(), 2);
        c.redirect_uris = col_text(stmt.get(), 3);
        c.created_at = sqlite3_column_int64(stmt.get(), 4);
        return c;
    }
    return std::nullopt;
}

std::vector<OAuthClient> IdentityStore::list_oauth_clients() {
    std::lock_guard lock(mutex_);
    auto stmt = prepare(db_,
        "SELECT client_id, client_secret, name, redirect_uris, created_at FROM oauth_clients ORDER BY created_at DESC");
    std::vector<OAuthClient> clients;
    while (sqlite3_step(stmt.get()) == SQLITE_ROW) {
        OAuthClient c;
        c.client_id = col_text(stmt.get(), 0);
        c.client_secret = col_text(stmt.get(), 1);
        c.name = col_text(stmt.get(), 2);
        c.redirect_uris = col_text(stmt.get(), 3);
        c.created_at = sqlite3_column_int64(stmt.get(), 4);
        clients.push_back(std::move(c));
    }
    return clients;
}

bool IdentityStore::update_oauth_client_redirect_uris(const std::string& client_id,
                                                      const std::string& redirect_uris_json) {
    std::lock_guard lock(mutex_);
    auto stmt = prepare(db_, "UPDATE oauth_clients SET redirect_uris = ? WHERE client_id = ?");
    bind_text(stmt.get(), 1, redirect_uris_json);
    bind_text(stmt.get(), 2, client_id);
    return sqlite3_step(stmt.get()) == SQLITE_DONE && sqlite3_changes(db_) > 0;
}

// Auth codes

bool IdentityStore::store_auth_code(const AuthCode& code) {
    std::lock_guard lock(mutex_);
    auto stmt = prepare(db_,
        "INSERT INTO auth_codes (code, client_id, account_id, redirect_uri, scope, code_challenge, expires_at, "
        "resource, nonce) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)");
    bind_text(stmt.get(), 1, transient_key(code.code));
    sqlite3_bind_text(stmt.get(), 2, code.client_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt.get(), 3, code.account_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt.get(), 4, code.redirect_uri.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt.get(), 5, code.scope.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt.get(), 6, code.code_challenge.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(stmt.get(), 7, code.expires_at);
    bind_text(stmt.get(), 8, code.resource);
    bind_text(stmt.get(), 9, code.nonce);
    return sqlite3_step(stmt.get()) == SQLITE_DONE;
}

std::optional<AuthCode> IdentityStore::get_auth_code(const std::string& code) {
    std::lock_guard lock(mutex_);
    auto stmt = prepare(db_,
        "SELECT code, client_id, account_id, redirect_uri, scope, code_challenge, expires_at, "
        "resource, nonce, redeemed_at FROM auth_codes WHERE code = ?");
    bind_text(stmt.get(), 1, transient_key(code));
    if (sqlite3_step(stmt.get()) == SQLITE_ROW) {
        AuthCode ac;
        ac.code = code;
        ac.client_id = col_text(stmt.get(), 1);
        ac.account_id = col_text(stmt.get(), 2);
        ac.redirect_uri = col_text(stmt.get(), 3);
        ac.scope = col_text(stmt.get(), 4);
        ac.code_challenge = col_text(stmt.get(), 5);
        ac.expires_at = sqlite3_column_int64(stmt.get(), 6);
        ac.resource = col_text(stmt.get(), 7);
        ac.nonce = col_text(stmt.get(), 8);
        ac.redeemed_at = sqlite3_column_int64(stmt.get(), 9);
        return ac;
    }
    return std::nullopt;
}

void IdentityStore::delete_auth_code(const std::string& code) {
    std::lock_guard lock(mutex_);
    auto stmt = prepare(db_, "DELETE FROM auth_codes WHERE code = ?");
    bind_text(stmt.get(), 1, transient_key(code));
    sqlite3_step(stmt.get());
}

std::optional<AuthCode> IdentityStore::consume_auth_code(const std::string& code) {
    std::lock_guard lock(mutex_);
    Transaction txn(db_);

    std::optional<AuthCode> result;
    {
        auto stmt = prepare(db_,
            "SELECT code, client_id, account_id, redirect_uri, scope, code_challenge, expires_at, "
            "resource, nonce FROM auth_codes WHERE code = ? AND redeemed_at = 0");
        bind_text(stmt.get(), 1, transient_key(code));
        if (sqlite3_step(stmt.get()) == SQLITE_ROW) {
            AuthCode ac;
            ac.code = code;
            ac.client_id = col_text(stmt.get(), 1);
            ac.account_id = col_text(stmt.get(), 2);
            ac.redirect_uri = col_text(stmt.get(), 3);
            ac.scope = col_text(stmt.get(), 4);
            ac.code_challenge = col_text(stmt.get(), 5);
            ac.expires_at = sqlite3_column_int64(stmt.get(), 6);
        ac.resource = col_text(stmt.get(), 7);
        ac.nonce = col_text(stmt.get(), 8);
            result = std::move(ac);
        }
    }

    if (result) {
        auto del = prepare(db_, "DELETE FROM auth_codes WHERE code = ?");
        bind_text(del.get(), 1, transient_key(code));
        sqlite3_step(del.get());
        // If the DELETE affected no rows another transaction already consumed
        // the code; treat it as invalid rather than issuing a second token set.
        if (sqlite3_changes(db_) == 0) {
            result.reset();
        }
    }

    txn.commit();
    return result;
}

void IdentityStore::delete_expired_auth_codes() {
    std::lock_guard lock(mutex_);
    auto stmt = prepare(db_, "DELETE FROM auth_codes WHERE expires_at < ?");
    sqlite3_bind_int64(stmt.get(), 1, now_seconds());
    sqlite3_step(stmt.get());
}

// Refresh tokens

namespace {

constexpr const char* kRefreshColumns =
    "SELECT token, client_id, account_id, scope, expires_at, family_id, family_expires_at, "
    "created_at, replaced_at, replaced_by, successor_sealed FROM refresh_tokens ";

RefreshToken read_refresh_row(sqlite3_stmt* stmt) {
    RefreshToken rt;
    rt.token = col_text(stmt, 0);
    rt.client_id = col_text(stmt, 1);
    rt.account_id = col_text(stmt, 2);
    rt.scope = col_text(stmt, 3);
    rt.expires_at = sqlite3_column_int64(stmt, 4);
    rt.family_id = col_text(stmt, 5);
    rt.family_expires_at = sqlite3_column_int64(stmt, 6);
    rt.created_at = sqlite3_column_int64(stmt, 7);
    rt.replaced_at = sqlite3_column_int64(stmt, 8);
    rt.replaced_by = col_text(stmt, 9);
    rt.successor_sealed = col_text(stmt, 10);
    return rt;
}

// Audit I2-1. Seals `plain` (the successor's raw value) under a keystream
// derived from `key_token`, the raw value of the token it replaced:
// block i = SHA-256(domain || key_token || i). The store keeps only the hash
// of key_token, so the sealed value is useless to anyone holding just the
// database; whoever presents key_token is exactly who may have the
// successor. Every key_token seals one value, so no keystream is reused.
std::string successor_keystream(const std::string& key_token, size_t len) {
    static const std::string kDomain = std::string("bsfchat-id refresh successor v1") + '\0';
    std::string out;
    for (uint32_t block = 0; out.size() < len; ++block) {
        std::string input = kDomain + key_token;
        for (int shift = 24; shift >= 0; shift -= 8) {
            input += static_cast<char>((block >> shift) & 0xff);
        }
        unsigned char digest[SHA256_DIGEST_LENGTH];
        SHA256(reinterpret_cast<const unsigned char*>(input.data()), input.size(), digest);
        out.append(reinterpret_cast<const char*>(digest), SHA256_DIGEST_LENGTH);
    }
    out.resize(len);
    return out;
}

std::string seal_successor(const std::string& key_token, const std::string& plain) {
    static constexpr char kHex[] = "0123456789abcdef";
    const auto pad = successor_keystream(key_token, plain.size());
    std::string out;
    out.reserve(plain.size() * 2);
    for (size_t i = 0; i < plain.size(); ++i) {
        auto c = static_cast<unsigned char>(plain[i] ^ pad[i]);
        out += kHex[c >> 4];
        out += kHex[c & 0x0f];
    }
    return out;
}

// Empty when `sealed` is malformed or does not open to the successor whose
// hash is `successor_hash` (a wrong key, or a corrupted row).
std::string open_successor(const std::string& key_token, const std::string& sealed,
                           const std::string& successor_hash) {
    if (sealed.empty() || sealed.size() % 2 != 0) return {};
    const auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        return -1;
    };
    const auto pad = successor_keystream(key_token, sealed.size() / 2);
    std::string plain;
    plain.reserve(sealed.size() / 2);
    for (size_t i = 0; i < sealed.size(); i += 2) {
        int hi = nibble(sealed[i]), lo = nibble(sealed[i + 1]);
        if (hi < 0 || lo < 0) return {};
        plain += static_cast<char>(static_cast<unsigned char>((hi << 4) | lo) ^
                                   static_cast<unsigned char>(pad[i / 2]));
    }
    if (hash_token(plain) != successor_hash) return {};
    return plain;
}

bool insert_refresh_row(sqlite3* db, const RefreshToken& token) {
    auto stmt = prepare(db,
        "INSERT INTO refresh_tokens (token, client_id, account_id, scope, expires_at, family_id, "
        "family_expires_at, created_at, replaced_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0)");
    bind_text(stmt.get(), 1, hash_token(token.token));
    bind_text(stmt.get(), 2, token.client_id);
    bind_text(stmt.get(), 3, token.account_id);
    bind_text(stmt.get(), 4, token.scope);
    sqlite3_bind_int64(stmt.get(), 5, token.expires_at);
    // A caller that predates families still gets one: its own.
    bind_text(stmt.get(), 6, token.family_id.empty() ? hash_token(token.token).substr(0, 32)
                                                      : token.family_id);
    sqlite3_bind_int64(stmt.get(), 7, token.family_expires_at ? token.family_expires_at : token.expires_at);
    sqlite3_bind_int64(stmt.get(), 8, token.created_at ? token.created_at : now_seconds());
    return sqlite3_step(stmt.get()) == SQLITE_DONE;
}

} // namespace

RedeemResult IdentityStore::redeem_auth_code(const std::string& code,
                                             const CodeRedemption& r) {
    std::lock_guard lock(mutex_);
    Transaction txn(db_);
    RedeemResult result;
    const auto key = transient_key(code);
    const auto& family_id = r.refresh.family_id;

    {
        auto upd = prepare(db_,
            "UPDATE auth_codes SET redeemed_at = ?, family_id = ?, access_token = ? "
            "WHERE code = ? AND redeemed_at = 0");
        sqlite3_bind_int64(upd.get(), 1, now_seconds());
        bind_text(upd.get(), 2, family_id);
        bind_text(upd.get(), 3, hash_token(r.access.session_id));
        bind_text(upd.get(), 4, key);
        if (sqlite3_step(upd.get()) != SQLITE_DONE) return result;
        if (sqlite3_changes(db_) == 0) {
            // Redeemed already. The store mutex serialises redemptions, so
            // whatever the first one bought is fully stored by now and the
            // revocation below cannot miss it (audit I2-4).
            std::string won_family, won_access;
            {
                auto stmt = prepare(db_, "SELECT family_id, access_token FROM auth_codes WHERE code = ?");
                bind_text(stmt.get(), 1, key);
                if (sqlite3_step(stmt.get()) != SQLITE_ROW) return result; // Unknown
                won_family = col_text(stmt.get(), 0);
                won_access = col_text(stmt.get(), 1);
            }
            revoke_family_locked(won_family);
            if (!won_access.empty()) {
                auto del = prepare(db_, "DELETE FROM sessions WHERE session_id = ? AND token_type = ?");
                bind_text(del.get(), 1, won_access);
                bind_text(del.get(), 2, token_type::kOidcAccess);
                sqlite3_step(del.get());
            }
            txn.commit();
            result.claim = CodeClaim::AlreadyRedeemed;
            return result;
        }
    }

    if (family_id.empty() || !insert_refresh_row(db_, r.refresh)) return result;
    {
        auto ins = prepare(db_,
            "INSERT INTO sessions (session_id, account_id, created_at, expires_at, token_type, scope, "
            "client_id, family_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?)");
        bind_text(ins.get(), 1, hash_token(r.access.session_id));
        bind_text(ins.get(), 2, r.access.account_id);
        sqlite3_bind_int64(ins.get(), 3, r.access.created_at);
        sqlite3_bind_int64(ins.get(), 4, r.access.expires_at);
        bind_text(ins.get(), 5, r.access.token_type);
        bind_text(ins.get(), 6, r.access.scope);
        bind_text(ins.get(), 7, r.access.client_id);
        bind_text(ins.get(), 8, family_id);
        if (sqlite3_step(ins.get()) != SQLITE_DONE) return result;
    }
    if (!r.consented_resource.empty()) {
        auto ins = prepare(db_,
            "INSERT OR IGNORE INTO family_consents (family_id, server_url, consented_at) "
            "VALUES (?, ?, ?)");
        bind_text(ins.get(), 1, family_id);
        bind_text(ins.get(), 2, r.consented_resource);
        sqlite3_bind_int64(ins.get(), 3, now_seconds());
        sqlite3_step(ins.get());
    }

    if (!r.carry_from_refresh_token.empty()) {
        // Only a LIVE token of the same account and client: whoever presents
        // it could already mint for every server its family consented to.
        std::string old_family;
        {
            auto stmt = prepare(db_, std::string(
                "SELECT family_id FROM refresh_tokens WHERE token = ? AND account_id = ? "
                "AND client_id = ? AND replaced_at = 0 AND expires_at >= ?4 "
                "AND family_expires_at >= ?4") + account_enabled("refresh_tokens"));
            bind_text(stmt.get(), 1, hash_token(r.carry_from_refresh_token));
            bind_text(stmt.get(), 2, r.refresh.account_id);
            bind_text(stmt.get(), 3, r.refresh.client_id);
            sqlite3_bind_int64(stmt.get(), 4, now_seconds());
            if (sqlite3_step(stmt.get()) == SQLITE_ROW) old_family = col_text(stmt.get(), 0);
        }
        if (!old_family.empty() && old_family != family_id) {
            auto copy = prepare(db_,
                "INSERT OR IGNORE INTO family_consents (family_id, server_url, consented_at) "
                "SELECT ?, server_url, consented_at FROM family_consents WHERE family_id = ?");
            bind_text(copy.get(), 1, family_id);
            bind_text(copy.get(), 2, old_family);
            sqlite3_step(copy.get());
            // The app replaces its token with the new one: the old grant
            // would only linger as an unused credential.
            auto del = prepare(db_, "DELETE FROM refresh_tokens WHERE family_id = ?");
            bind_text(del.get(), 1, old_family);
            sqlite3_step(del.get());
            auto delc = prepare(db_, "DELETE FROM family_consents WHERE family_id = ?");
            bind_text(delc.get(), 1, old_family);
            sqlite3_step(delc.get());
            result.carried = true;
        }
    }

    txn.commit();
    result.claim = CodeClaim::Claimed;
    return result;
}

bool IdentityStore::store_refresh_token(const RefreshToken& token) {
    std::lock_guard lock(mutex_);
    return insert_refresh_row(db_, token);
}

std::optional<RefreshToken> IdentityStore::get_refresh_token(const std::string& token) {
    std::lock_guard lock(mutex_);
    auto stmt = prepare(db_, std::string(kRefreshColumns) + "WHERE token = ?" +
                                 account_enabled("refresh_tokens"));
    bind_text(stmt.get(), 1, hash_token(token));
    if (sqlite3_step(stmt.get()) == SQLITE_ROW) return read_refresh_row(stmt.get());
    return std::nullopt;
}

void IdentityStore::delete_refresh_token(const std::string& token) {
    std::lock_guard lock(mutex_);
    auto stmt = prepare(db_, "DELETE FROM refresh_tokens WHERE token = ?");
    bind_text(stmt.get(), 1, hash_token(token));
    sqlite3_step(stmt.get());
}

RotateResult IdentityStore::rotate_refresh_token(const std::string& old_token,
                                                 const RefreshToken& replacement,
                                                 int64_t grace_seconds,
                                                 std::string* successor_out) {
    std::lock_guard lock(mutex_);
    Transaction txn(db_);

    std::optional<RefreshToken> current;
    {
        auto stmt = prepare(db_, std::string(kRefreshColumns) + "WHERE token = ?" +
                                     account_enabled("refresh_tokens"));
        bind_text(stmt.get(), 1, hash_token(old_token));
        if (sqlite3_step(stmt.get()) == SQLITE_ROW) current = read_refresh_row(stmt.get());
    }
    if (!current) return RotateResult::Invalid;

    const auto now = now_seconds();

    // The successor inherits the family and its absolute expiry whatever the
    // caller filled in: rotation must not be able to extend a grant.
    RefreshToken next = replacement;
    next.family_id = current->family_id;
    next.family_expires_at = current->family_expires_at;
    next.created_at = current->created_at;
    next.account_id = current->account_id;
    next.client_id = current->client_id;
    next.scope = current->scope;
    if (next.expires_at > next.family_expires_at) next.expires_at = next.family_expires_at;

    // Audit I-16: refreshes racing with the same token (or a retry after a
    // lost reply) used to revoke the family, signing the app out. A retired
    // token is a retry, not a replay, when it was retired within the grace
    // window and the token that replaced it has not been used yet — i.e. it
    // is the token immediately before the live one.
    //
    // Audit I2-1: the retry used to get a fresh sibling, so a thief replaying
    // inside the window walked away with a chain of their own that no later
    // replay check would ever see. Now every retry is answered with the SAME
    // successor, opened from successor_sealed, however many come (I2-4: three
    // parallel refreshes). Whoever holds it, there is one chain, and the
    // first replay of a spent token by either party revokes it.
    if (current->replaced_at != 0 && grace_seconds > 0 &&
        now - current->replaced_at <= grace_seconds && !current->replaced_by.empty() &&
        current->family_expires_at >= now) {
        bool successor_unused = false;
        {
            auto stmt = prepare(db_,
                "SELECT replaced_at FROM refresh_tokens WHERE token = ? AND family_id = ?");
            bind_text(stmt.get(), 1, current->replaced_by);
            bind_text(stmt.get(), 2, current->family_id);
            successor_unused = sqlite3_step(stmt.get()) == SQLITE_ROW &&
                               sqlite3_column_int64(stmt.get(), 0) == 0;
        }
        if (successor_unused) {
            auto successor = open_successor(old_token, current->successor_sealed,
                                            current->replaced_by);
            if (!successor.empty()) {
                if (successor_out) *successor_out = successor;
                txn.commit();
                return RotateResult::RetriedInGrace;
            }
            // Not recoverable (retired before this build, say). Replace the
            // unused successor rather than add a sibling: still one chain.
            {
                auto del = prepare(db_, "DELETE FROM refresh_tokens WHERE token = ? AND family_id = ?");
                bind_text(del.get(), 1, current->replaced_by);
                bind_text(del.get(), 2, current->family_id);
                sqlite3_step(del.get());
            }
            if (!insert_refresh_row(db_, next)) return RotateResult::Invalid;
            {
                auto upd = prepare(db_,
                    "UPDATE refresh_tokens SET replaced_by = ?, successor_sealed = ? WHERE token = ?");
                bind_text(upd.get(), 1, hash_token(next.token));
                bind_text(upd.get(), 2, seal_successor(old_token, next.token));
                bind_text(upd.get(), 3, current->token);
                sqlite3_step(upd.get());
            }
            if (successor_out) *successor_out = next.token;
            txn.commit();
            return RotateResult::RetriedInGrace;
        }
    }

    if (current->replaced_at != 0) {
        // A retired token came back. Either the client is replaying (it lost
        // the response and retried — its family is dead to it anyway, since it
        // never received the successor) or somebody else holds a copy. Kill
        // the family so the copy stops working too (OAuth 2.0 Security BCP,
        // refresh token rotation), and the access tokens it minted.
        revoke_family_locked(current->family_id);
        txn.commit();
        return RotateResult::Reused;
    }

    if (current->expires_at < now || current->family_expires_at < now) {
        revoke_family_locked(current->family_id);
        txn.commit();
        return RotateResult::Invalid;
    }

    {
        auto upd = prepare(db_,
            "UPDATE refresh_tokens SET replaced_at = ?, replaced_by = ?, successor_sealed = ? "
            "WHERE token = ? AND replaced_at = 0");
        sqlite3_bind_int64(upd.get(), 1, now);
        bind_text(upd.get(), 2, hash_token(next.token));
        bind_text(upd.get(), 3, seal_successor(old_token, next.token));
        bind_text(upd.get(), 4, current->token); // already the stored hash
        if (sqlite3_step(upd.get()) != SQLITE_DONE || sqlite3_changes(db_) == 0) {
            return RotateResult::Invalid;
        }
    }
    {
        // `current` has now been used, so its predecessor can no longer be
        // retried: nothing needs that sealed copy any more.
        auto wipe = prepare(db_,
            "UPDATE refresh_tokens SET successor_sealed = '' WHERE replaced_by = ? AND family_id = ?");
        bind_text(wipe.get(), 1, current->token);
        bind_text(wipe.get(), 2, current->family_id);
        sqlite3_step(wipe.get());
    }

    if (!insert_refresh_row(db_, next)) return RotateResult::Invalid;

    if (successor_out) *successor_out = next.token;
    txn.commit();
    return RotateResult::Rotated;
}

void IdentityStore::revoke_family_locked(const std::string& family_id) {
    if (family_id.empty()) return;
    auto del = prepare(db_, "DELETE FROM refresh_tokens WHERE family_id = ?");
    bind_text(del.get(), 1, family_id);
    sqlite3_step(del.get());
    // And every access token the grant minted (I2-4), and its consents.
    auto acc = prepare(db_, "DELETE FROM sessions WHERE family_id = ? AND token_type = ?");
    bind_text(acc.get(), 1, family_id);
    bind_text(acc.get(), 2, token_type::kOidcAccess);
    sqlite3_step(acc.get());
    auto con = prepare(db_, "DELETE FROM family_consents WHERE family_id = ?");
    bind_text(con.get(), 1, family_id);
    sqlite3_step(con.get());
}

void IdentityStore::wipe_stale_successors(int64_t grace_seconds) {
    std::lock_guard lock(mutex_);
    auto stmt = prepare(db_,
        "UPDATE refresh_tokens SET successor_sealed = '' "
        "WHERE successor_sealed != '' AND replaced_at != 0 AND replaced_at < ?");
    sqlite3_bind_int64(stmt.get(), 1, now_seconds() - grace_seconds);
    sqlite3_step(stmt.get());
}

void IdentityStore::revoke_refresh_token_family(const std::string& token) {
    std::lock_guard lock(mutex_);
    Transaction txn(db_);
    std::string family_id;
    {
        auto stmt = prepare(db_, "SELECT family_id FROM refresh_tokens WHERE token = ?");
        bind_text(stmt.get(), 1, hash_token(token));
        if (sqlite3_step(stmt.get()) == SQLITE_ROW) family_id = col_text(stmt.get(), 0);
    }
    revoke_family_locked(family_id);
    txn.commit();
}

std::vector<RefreshToken> IdentityStore::list_refresh_tokens_for_account(const std::string& account_id) {
    std::lock_guard lock(mutex_);
    auto stmt = prepare(db_, std::string(kRefreshColumns) +
        "WHERE account_id = ? AND replaced_at = 0 AND expires_at >= ? ORDER BY created_at DESC");
    bind_text(stmt.get(), 1, account_id);
    sqlite3_bind_int64(stmt.get(), 2, now_seconds());
    std::vector<RefreshToken> out;
    std::set<std::string> families;
    while (sqlite3_step(stmt.get()) == SQLITE_ROW) {
        auto rt = read_refresh_row(stmt.get());
        if (families.insert(rt.family_id).second) out.push_back(std::move(rt));
    }
    return out;
}

bool IdentityStore::delete_refresh_family(const std::string& account_id, const std::string& family_id) {
    if (family_id.empty()) return false;
    std::lock_guard lock(mutex_);
    Transaction txn(db_);
    auto stmt = prepare(db_, "DELETE FROM refresh_tokens WHERE account_id = ? AND family_id = ?");
    bind_text(stmt.get(), 1, account_id);
    bind_text(stmt.get(), 2, family_id);
    if (sqlite3_step(stmt.get()) != SQLITE_DONE || sqlite3_changes(db_) == 0) return false;
    revoke_family_locked(family_id);
    txn.commit();
    return true;
}

void IdentityStore::delete_expired_refresh_tokens() {
    std::lock_guard lock(mutex_);
    auto stmt = prepare(db_, "DELETE FROM refresh_tokens WHERE expires_at < ?");
    sqlite3_bind_int64(stmt.get(), 1, now_seconds());
    sqlite3_step(stmt.get());
}

// Sessions

bool IdentityStore::create_session(const Session& session) {
    std::lock_guard lock(mutex_);
    auto stmt = prepare(db_,
        "INSERT INTO sessions (session_id, account_id, created_at, expires_at, token_type, scope, client_id, "
        "family_id, device, ip) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)");
    bind_text(stmt.get(), 1, hash_token(session.session_id));
    bind_text(stmt.get(), 2, session.account_id);
    sqlite3_bind_int64(stmt.get(), 3, session.created_at);
    sqlite3_bind_int64(stmt.get(), 4, session.expires_at);
    bind_text(stmt.get(), 5, session.token_type);
    bind_text(stmt.get(), 6, session.scope);
    bind_text(stmt.get(), 7, session.client_id);
    bind_text(stmt.get(), 8, session.family_id);
    bind_text(stmt.get(), 9, session.device);
    bind_text(stmt.get(), 10, session.ip);
    return sqlite3_step(stmt.get()) == SQLITE_DONE;
}

namespace {

std::optional<Session> read_session_row(sqlite3_stmt* stmt) {
    if (sqlite3_step(stmt) != SQLITE_ROW) return std::nullopt;
    Session s;
    s.session_id = col_text(stmt, 0);
    s.account_id = col_text(stmt, 1);
    s.created_at = sqlite3_column_int64(stmt, 2);
    s.expires_at = sqlite3_column_int64(stmt, 3);
    s.token_type = col_text(stmt, 4);
    s.scope = col_text(stmt, 5);
    s.client_id = col_text(stmt, 6);
    s.device = col_text(stmt, 7);
    s.ip = col_text(stmt, 8);
    return s;
}

constexpr const char* kSessionColumns =
    "SELECT session_id, account_id, created_at, expires_at, token_type, scope, client_id, device, ip "
    "FROM sessions ";

} // namespace

std::optional<Session> IdentityStore::get_session(const std::string& session_id) {
    std::lock_guard lock(mutex_);
    auto stmt = prepare(db_, std::string(kSessionColumns) + "WHERE session_id = ?");
    bind_text(stmt.get(), 1, hash_token(session_id));
    return read_session_row(stmt.get());
}

std::optional<Session> IdentityStore::get_browser_session(const std::string& session_id) {
    std::lock_guard lock(mutex_);
    auto stmt = prepare(db_, std::string(kSessionColumns) + "WHERE session_id = ? AND token_type = ?" +
                                 account_enabled("sessions"));
    bind_text(stmt.get(), 1, hash_token(session_id));
    bind_text(stmt.get(), 2, token_type::kBrowserSession);
    return read_session_row(stmt.get());
}

std::optional<Session> IdentityStore::get_oidc_access_token(const std::string& token) {
    std::lock_guard lock(mutex_);
    auto stmt = prepare(db_, std::string(kSessionColumns) + "WHERE session_id = ? AND token_type = ?" +
                                 account_enabled("sessions"));
    bind_text(stmt.get(), 1, hash_token(token));
    bind_text(stmt.get(), 2, token_type::kOidcAccess);
    return read_session_row(stmt.get());
}

void IdentityStore::delete_session(const std::string& session_id) {
    std::lock_guard lock(mutex_);
    auto stmt = prepare(db_, "DELETE FROM sessions WHERE session_id = ?");
    bind_text(stmt.get(), 1, hash_token(session_id));
    sqlite3_step(stmt.get());
}

bool IdentityStore::delete_stored_session(const std::string& account_id, const std::string& stored_id) {
    std::lock_guard lock(mutex_);
    auto stmt = prepare(db_, "DELETE FROM sessions WHERE account_id = ? AND session_id = ?");
    bind_text(stmt.get(), 1, account_id);
    bind_text(stmt.get(), 2, stored_id);
    return sqlite3_step(stmt.get()) == SQLITE_DONE && sqlite3_changes(db_) > 0;
}

void IdentityStore::delete_expired_sessions() {
    std::lock_guard lock(mutex_);
    auto stmt = prepare(db_, "DELETE FROM sessions WHERE expires_at < ?");
    sqlite3_bind_int64(stmt.get(), 1, now_seconds());
    sqlite3_step(stmt.get());
}

std::vector<Session> IdentityStore::list_sessions_for_account(const std::string& account_id) {
    std::lock_guard lock(mutex_);
    auto stmt = prepare(db_, std::string(kSessionColumns) +
        "WHERE account_id = ? AND token_type = ? ORDER BY created_at DESC");
    bind_text(stmt.get(), 1, account_id);
    bind_text(stmt.get(), 2, token_type::kBrowserSession);

    std::vector<Session> sessions;
    while (auto s = read_session_row(stmt.get())) {
        sessions.push_back(std::move(*s));
    }
    return sessions;
}

// TOTP

void IdentityStore::set_totp_secret(const std::string& account_id, const std::string& secret,
                                    const std::vector<std::string>& backup_codes) {
    // Hash outside the lock — PBKDF2 over eight codes is not something to hold
    // the store mutex for.
    auto hashed_json = hash_backup_codes(backup_codes).dump();

    std::lock_guard lock(mutex_);
    auto stmt = prepare(db_,
        "INSERT OR REPLACE INTO user_totp (account_id, secret, enabled, backup_codes) VALUES (?, ?, 0, ?)");
    bind_text(stmt.get(), 1, account_id);
    bind_text(stmt.get(), 2, secret);
    bind_text(stmt.get(), 3, hashed_json);
    sqlite3_step(stmt.get());
}

std::optional<TotpInfo> IdentityStore::get_totp(const std::string& account_id) {
    std::lock_guard lock(mutex_);
    auto stmt = prepare(db_,
        "SELECT secret, enabled, backup_codes FROM user_totp WHERE account_id = ?");
    sqlite3_bind_text(stmt.get(), 1, account_id.c_str(), -1, SQLITE_TRANSIENT);
    if (sqlite3_step(stmt.get()) == SQLITE_ROW) {
        TotpInfo info;
        info.secret = col_text(stmt.get(), 0);
        info.enabled = sqlite3_column_int(stmt.get(), 1) != 0;
        info.backup_codes_json = col_text(stmt.get(), 2);
        return info;
    }
    return std::nullopt;
}

bool IdentityStore::replace_backup_codes(const std::string& account_id,
                                         const std::vector<std::string>& backup_codes) {
    auto hashed_json = hash_backup_codes(backup_codes).dump();
    std::lock_guard lock(mutex_);
    auto stmt = prepare(db_, "UPDATE user_totp SET backup_codes = ? WHERE account_id = ? AND enabled = 1");
    bind_text(stmt.get(), 1, hashed_json);
    bind_text(stmt.get(), 2, account_id);
    return sqlite3_step(stmt.get()) == SQLITE_DONE && sqlite3_changes(db_) > 0;
}

void IdentityStore::enable_totp(const std::string& account_id) {
    std::lock_guard lock(mutex_);
    auto stmt = prepare(db_, "UPDATE user_totp SET enabled = 1 WHERE account_id = ?");
    sqlite3_bind_text(stmt.get(), 1, account_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_step(stmt.get());
}

bool IdentityStore::accept_totp_step(const std::string& account_id, uint64_t step) {
    std::lock_guard lock(mutex_);
    // Compare-and-set in one statement, so two logins racing with the same
    // code cannot both see the old value.
    auto stmt = prepare(db_, "UPDATE user_totp SET last_step = ?1 WHERE account_id = ?2 AND last_step < ?1");
    sqlite3_bind_int64(stmt.get(), 1, static_cast<int64_t>(step));
    bind_text(stmt.get(), 2, account_id);
    return sqlite3_step(stmt.get()) == SQLITE_DONE && sqlite3_changes(db_) > 0;
}

void IdentityStore::disable_totp(const std::string& account_id) {
    std::lock_guard lock(mutex_);
    auto stmt = prepare(db_, "DELETE FROM user_totp WHERE account_id = ?");
    sqlite3_bind_text(stmt.get(), 1, account_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_step(stmt.get());
}

bool IdentityStore::consume_backup_code(const std::string& account_id, const std::string& code) {
    if (code.empty()) return false;

    const auto normalized = bsfchat::normalize_backup_code(code);
    const std::string prefix = kNormalizedCodePrefix;

    // Up to eight PBKDF2 hashes, so they run without the store mutex: holding
    // it stalled every other request for each mistyped code. The spent code is
    // removed only if the list is still the one that was checked; if it
    // changed meanwhile (another code spent, codes regenerated) the new list
    // is checked from the start, so one code can never be accepted twice.
    while (true) {
        std::string codes_str;
        {
            std::lock_guard lock(mutex_);
            auto stmt = prepare(db_, "SELECT backup_codes FROM user_totp WHERE account_id = ?");
            bind_text(stmt.get(), 1, account_id);
            if (sqlite3_step(stmt.get()) != SQLITE_ROW) return false;
            codes_str = col_text(stmt.get(), 0);
        }

        auto codes = nlohmann::json::parse(codes_str, nullptr, false);
        if (codes.is_discarded() || !codes.is_array()) return false;

        // Compare against every entry without breaking early, so a wrong code
        // always costs the same work regardless of position.
        size_t match_index = codes.size();
        for (size_t i = 0; i < codes.size(); ++i) {
            if (!codes[i].is_string()) continue;
            auto stored = codes[i].get<std::string>();
            bool ok = stored.rfind(prefix, 0) == 0
                          ? verify_password(normalized, stored.substr(prefix.size()))
                      : stored.rfind("$pbkdf2", 0) == 0
                          // Issued before audit 3: compared exactly, as printed.
                          ? verify_password(code, stored)
                          // Legacy plaintext entry (pre-migration write from an
                          // older build); still accepted so nobody is locked out.
                          : constant_time_equals(stored, code);
            if (ok && match_index == codes.size()) {
                match_index = i;
            }
        }
        if (match_index == codes.size()) return false;

        codes.erase(codes.begin() + static_cast<long>(match_index));

        std::lock_guard lock(mutex_);
        auto stmt = prepare(db_,
            "UPDATE user_totp SET backup_codes = ? WHERE account_id = ? AND backup_codes = ?");
        bind_text(stmt.get(), 1, codes.dump());
        bind_text(stmt.get(), 2, account_id);
        bind_text(stmt.get(), 3, codes_str);
        // A failed write refuses the code rather than accept one not burned.
        if (sqlite3_step(stmt.get()) != SQLITE_DONE) return false;
        if (sqlite3_changes(db_) > 0) return true;
    }
}

// Login tokens

void IdentityStore::create_login_token(const std::string& token, const std::string& account_id, int64_t expires_at) {
    std::lock_guard lock(mutex_);
    auto stmt = prepare(db_,
        "INSERT INTO login_tokens (token, account_id, expires_at) VALUES (?, ?, ?)");
    bind_text(stmt.get(), 1, transient_key(token));
    sqlite3_bind_text(stmt.get(), 2, account_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(stmt.get(), 3, expires_at);
    sqlite3_step(stmt.get());
}

std::optional<std::string> IdentityStore::validate_login_token(const std::string& token) {
    std::lock_guard lock(mutex_);
    auto now = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    auto stmt = prepare(db_,
        "SELECT account_id FROM login_tokens WHERE token = ? AND expires_at > ?");
    bind_text(stmt.get(), 1, transient_key(token));
    sqlite3_bind_int64(stmt.get(), 2, now);
    if (sqlite3_step(stmt.get()) == SQLITE_ROW) {
        return col_text(stmt.get(), 0);
    }
    return std::nullopt;
}

void IdentityStore::delete_login_token(const std::string& token) {
    std::lock_guard lock(mutex_);
    auto stmt = prepare(db_, "DELETE FROM login_tokens WHERE token = ?");
    bind_text(stmt.get(), 1, transient_key(token));
    sqlite3_step(stmt.get());
}

bool IdentityStore::record_login_token_failure(const std::string& token, int max_attempts) {
    std::lock_guard lock(mutex_);
    Transaction txn(db_);

    int attempts = 0;
    {
        auto stmt = prepare(db_, "SELECT attempts FROM login_tokens WHERE token = ?");
        bind_text(stmt.get(), 1, transient_key(token));
        if (sqlite3_step(stmt.get()) != SQLITE_ROW) {
            txn.commit();
            return true; // already gone
        }
        attempts = sqlite3_column_int(stmt.get(), 0);
    }

    attempts += 1;
    bool destroy = attempts >= max_attempts;

    if (destroy) {
        // Burn the token: a wrong second factor must not leave a credential
        // that can be retried for the remainder of its five minute lifetime.
        auto del = prepare(db_, "DELETE FROM login_tokens WHERE token = ?");
        bind_text(del.get(), 1, transient_key(token));
        sqlite3_step(del.get());
    } else {
        auto upd = prepare(db_, "UPDATE login_tokens SET attempts = ? WHERE token = ?");
        sqlite3_bind_int(upd.get(), 1, attempts);
        bind_text(upd.get(), 2, transient_key(token));
        sqlite3_step(upd.get());
    }

    txn.commit();
    return destroy;
}

void IdentityStore::delete_expired_login_tokens() {
    std::lock_guard lock(mutex_);
    auto stmt = prepare(db_, "DELETE FROM login_tokens WHERE expires_at < ?");
    sqlite3_bind_int64(stmt.get(), 1, now_seconds());
    sqlite3_step(stmt.get());
}

// Consent requests

bool IdentityStore::store_consent_request(const ConsentRequest& request) {
    std::lock_guard lock(mutex_);
    auto stmt = prepare(db_,
        "INSERT INTO consent_requests "
        "(token, session_id, account_id, client_id, redirect_uri, scope, state, code_challenge, expires_at, "
        "resource, nonce) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)");
    bind_text(stmt.get(), 1, transient_key(request.token));
    // The browser session this prompt is bound to, hashed like the sessions
    // table itself: the raw value would be a live session id at rest.
    bind_text(stmt.get(), 2, hash_token(request.session_id));
    bind_text(stmt.get(), 3, request.account_id);
    bind_text(stmt.get(), 4, request.client_id);
    bind_text(stmt.get(), 5, request.redirect_uri);
    bind_text(stmt.get(), 6, request.scope);
    bind_text(stmt.get(), 7, request.state);
    bind_text(stmt.get(), 8, request.code_challenge);
    sqlite3_bind_int64(stmt.get(), 9, request.expires_at);
    bind_text(stmt.get(), 10, request.resource);
    bind_text(stmt.get(), 11, request.nonce);
    return sqlite3_step(stmt.get()) == SQLITE_DONE;
}

ConsentDecision IdentityStore::consume_consent_request(const std::string& token,
                                                      const std::string& session_id,
                                                      const std::string& session_account_id) {
    ConsentDecision decision;
    if (token.empty() || session_id.empty()) return decision; // Unknown

    std::lock_guard lock(mutex_);
    Transaction txn(db_);

    const auto presented = hash_token(session_id);

    ConsentRequest row;
    bool found = false;
    {
        // Looked up by token alone so the three failure modes can be told
        // apart. The session is compared HERE, in C++, and a mismatch returns
        // nothing about the row — the SQL-side match this replaces gave the
        // same guarantee and this keeps it.
        auto stmt = prepare(db_,
            "SELECT token, session_id, account_id, client_id, redirect_uri, scope, state, code_challenge, expires_at, "
            "resource, nonce, consumed_at FROM consent_requests WHERE token = ?");
        bind_text(stmt.get(), 1, transient_key(token));
        if (sqlite3_step(stmt.get()) == SQLITE_ROW) {
            row.token = token;
            row.session_id = col_text(stmt.get(), 1);
            row.account_id = col_text(stmt.get(), 2);
            row.client_id = col_text(stmt.get(), 3);
            row.redirect_uri = col_text(stmt.get(), 4);
            row.scope = col_text(stmt.get(), 5);
            row.state = col_text(stmt.get(), 6);
            row.code_challenge = col_text(stmt.get(), 7);
            row.expires_at = sqlite3_column_int64(stmt.get(), 8);
            row.resource = col_text(stmt.get(), 9);
            row.nonce = col_text(stmt.get(), 10);
            row.consumed_at = sqlite3_column_int64(stmt.get(), 11);
            found = true;
        }
    }

    if (!found) {
        decision.outcome = ConsentOutcome::Unknown;
        return decision;
    }
    // Constant-time is not the point here (the token, not the session, is the
    // unguessable half), but the comparison must be exact.
    if (row.session_id != presented) {
        // Not spendable either way — a prompt belongs to the session it was
        // shown to, full stop. The only question is whether we can say
        // something useful about WHY, and we can when the caller is signed in
        // as the account the prompt was issued for: that is a browser that
        // signed in again, not a stranger.
        if (row.consumed_at == 0 && !session_account_id.empty()
            && session_account_id == row.account_id) {
            // Left PENDING, deliberately. "A decision this store refuses does
            // not burn the prompt" is an invariant worth keeping literally —
            // it is what stops any rejected POST becoming a way to cancel
            // somebody's sign-in — and burning it buys nothing here, because
            // the caller is about to be re-prompted with a brand-new one.
            // Nothing loops: the re-prompt is a GET that renders a page.
            decision.outcome = ConsentOutcome::SessionSuperseded;
            decision.request = std::move(row);
            return decision;
        }
        decision.outcome = ConsentOutcome::SessionMismatch;
        return decision;
    }
    if (row.consumed_at != 0) {
        decision.outcome = ConsentOutcome::AlreadyAnswered;
        decision.request = std::move(row);
        return decision;
    }
    if (row.expires_at < now_seconds()) {
        decision.outcome = ConsentOutcome::Expired;
        decision.request = std::move(row);
        return decision;
    }

    {
        // Conditional on consumed_at = 0, which is what keeps this single-use:
        // two POSTs racing each other both read a pending row, and exactly one
        // of the updates changes anything.
        auto upd = prepare(db_,
            "UPDATE consent_requests SET consumed_at = ? "
            "WHERE token = ? AND session_id = ? AND consumed_at = 0");
        sqlite3_bind_int64(upd.get(), 1, now_seconds());
        bind_text(upd.get(), 2, transient_key(token));
        bind_text(upd.get(), 3, presented);
        sqlite3_step(upd.get());
        if (sqlite3_changes(db_) == 0) {
            // Lost the race — do not issue a second code for one prompt.
            decision.outcome = ConsentOutcome::AlreadyAnswered;
            decision.request = std::move(row);
            txn.commit();
            return decision;
        }
    }

    row.consumed_at = now_seconds();
    decision.outcome = ConsentOutcome::Granted;
    decision.request = std::move(row);

    txn.commit();
    return decision;
}

void IdentityStore::delete_expired_consent_requests() {
    std::lock_guard lock(mutex_);
    auto stmt = prepare(db_, "DELETE FROM consent_requests WHERE expires_at < ?");
    sqlite3_bind_int64(stmt.get(), 1, now_seconds());
    sqlite3_step(stmt.get());
}

void IdentityStore::sweep_expired() {
    delete_expired_sessions();
    delete_expired_auth_codes();
    delete_expired_login_tokens();
    delete_expired_consent_requests();
    delete_expired_refresh_tokens();
    wipe_stale_successors(kMaxRefreshGraceSeconds);
    delete_orphaned_family_consents();
}

void IdentityStore::delete_orphaned_family_consents() {
    std::lock_guard lock(mutex_);
    // Families whose last token expired or was deleted with its account.
    exec("DELETE FROM family_consents WHERE family_id NOT IN "
         "(SELECT DISTINCT family_id FROM refresh_tokens)");
}

// Server memberships

void IdentityStore::add_server_membership(const std::string& account_id,
                                           const std::string& server_url,
                                           const std::string& server_name) {
    std::lock_guard lock(mutex_);
    // An upsert rather than INSERT OR REPLACE, which would drop the row and
    // with it consented_at.
    auto stmt = prepare(db_,
        "INSERT INTO server_memberships (account_id, server_url, server_name, joined_at) "
        "VALUES (?, ?, ?, strftime('%s','now')) "
        // A re-add without a name keeps the one the row has (audit 3).
        "ON CONFLICT(account_id, server_url) DO UPDATE SET server_name = CASE "
        "WHEN excluded.server_name = '' THEN server_memberships.server_name "
        "ELSE excluded.server_name END, joined_at = excluded.joined_at");
    bind_text(stmt.get(), 1, account_id);
    bind_text(stmt.get(), 2, server_url);
    bind_text(stmt.get(), 3, server_name);
    sqlite3_step(stmt.get());
}

bool IdentityStore::record_server_signin(const std::string& account_id,
                                         const std::string& server_url,
                                         const std::string& server_name,
                                         size_t max_memberships) {
    std::lock_guard lock(mutex_);
    Transaction txn(db_);
    {
        auto have = prepare(db_,
            "SELECT 1 FROM server_memberships WHERE account_id = ? AND server_url = ?");
        bind_text(have.get(), 1, account_id);
        bind_text(have.get(), 2, server_url);
        if (sqlite3_step(have.get()) == SQLITE_ROW) {
            // Already listed; a name the user chose is kept. The sign-in
            // went through the consent page, so the row now counts as
            // consented (I-1) even if it was first added by hand.
            auto mark = prepare(db_,
                "UPDATE server_memberships SET consented_at = strftime('%s','now') "
                "WHERE account_id = ? AND server_url = ?");
            bind_text(mark.get(), 1, account_id);
            bind_text(mark.get(), 2, server_url);
            sqlite3_step(mark.get());
            txn.commit();
            return true;
        }
    }
    {
        auto count = prepare(db_, "SELECT COUNT(*) FROM server_memberships WHERE account_id = ?");
        bind_text(count.get(), 1, account_id);
        if (sqlite3_step(count.get()) == SQLITE_ROW &&
            static_cast<size_t>(sqlite3_column_int64(count.get(), 0)) >= max_memberships) {
            txn.commit();
            return false;
        }
    }
    auto ins = prepare(db_,
        "INSERT INTO server_memberships (account_id, server_url, server_name, joined_at, "
        "consented_at) VALUES (?, ?, ?, strftime('%s','now'), strftime('%s','now'))");
    bind_text(ins.get(), 1, account_id);
    bind_text(ins.get(), 2, server_url);
    bind_text(ins.get(), 3, server_name);
    const bool ok = sqlite3_step(ins.get()) == SQLITE_DONE;
    txn.commit();
    return ok;
}

void IdentityStore::remove_server_membership(const std::string& account_id,
                                              const std::string& server_url) {
    std::lock_guard lock(mutex_);
    auto stmt = prepare(db_,
        "DELETE FROM server_memberships WHERE account_id = ? AND server_url = ?");
    sqlite3_bind_text(stmt.get(), 1, account_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt.get(), 2, server_url.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_step(stmt.get());
}

std::vector<IdentityStore::ServerMembership>
IdentityStore::list_server_memberships(const std::string& account_id) {
    std::lock_guard lock(mutex_);
    auto stmt = prepare(db_,
        "SELECT id, server_url, server_name, joined_at, consented_at "
        "FROM server_memberships WHERE account_id = ? ORDER BY joined_at ASC");
    sqlite3_bind_text(stmt.get(), 1, account_id.c_str(), -1, SQLITE_TRANSIENT);
    std::vector<ServerMembership> out;
    while (sqlite3_step(stmt.get()) == SQLITE_ROW) {
        ServerMembership m;
        m.id = std::to_string(sqlite3_column_int64(stmt.get(), 0));
        m.server_url = col_text(stmt.get(), 1);
        m.server_name = col_text(stmt.get(), 2);
        m.joined_at = sqlite3_column_int64(stmt.get(), 3);
        m.consented_at = sqlite3_column_int64(stmt.get(), 4);
        out.push_back(std::move(m));
    }
    return out;
}

bool IdentityStore::family_signin_consented(const std::string& family_id,
                                            const std::string& server_url) {
    if (family_id.empty() || server_url.empty()) return false;
    std::lock_guard lock(mutex_);
    auto stmt = prepare(db_, "SELECT 1 FROM family_consents WHERE family_id = ? AND server_url = ?");
    bind_text(stmt.get(), 1, family_id);
    bind_text(stmt.get(), 2, server_url);
    return sqlite3_step(stmt.get()) == SQLITE_ROW;
}

bool IdentityStore::server_signin_consented(const std::string& account_id,
                                            const std::string& server_url) {
    if (server_url.empty()) return false;
    std::lock_guard lock(mutex_);
    auto stmt = prepare(db_,
        "SELECT 1 FROM server_memberships WHERE account_id = ? AND server_url = ? "
        "AND consented_at != 0");
    bind_text(stmt.get(), 1, account_id);
    bind_text(stmt.get(), 2, server_url);
    return sqlite3_step(stmt.get()) == SQLITE_ROW;
}

} // namespace bsfchat::id
