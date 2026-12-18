#pragma once

#include <sqlite3.h>
#include <nlohmann/json.hpp>

#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

namespace bsfchat::id {

// The most servers one account's list may hold. Shared by /api/servers and by
// the automatic record a first-party sign-in makes.
inline constexpr size_t kMaxServerMemberships = 100;

struct Account {
    std::string id;
    std::string username;
    std::string email;
    std::string password_hash;
    std::string display_name;
    std::string avatar_url;
    bool is_admin = false;
    int64_t created_at = 0;
    int64_t updated_at = 0;
    // Non-zero once an admin has disabled the account (security audit H1).
    // Disabling used to blank password_hash and nothing else; the flag is
    // what every credential lookup now checks, and it is reversible.
    int64_t disabled_at = 0;
    // Non-zero once the account was deleted (audit I-12). The row stays as a
    // tombstone holding only id, username and its skeleton, created_at and
    // these timestamps, so nobody can register the name and pass as the
    // former owner. A deleted account is also disabled, permanently.
    int64_t deleted_at = 0;

    bool disabled() const { return disabled_at != 0; }
    bool deleted() const { return deleted_at != 0; }
};

struct OAuthClient {
    std::string client_id;
    // Plaintext when handed to create_oauth_client(); the store keeps only
    // "sha256$<hex>" (crypto/Secrets.h), and that is what reads return. Empty
    // means a public client.
    std::string client_secret;
    std::string name;
    std::string redirect_uris; // JSON array stored as text
    int64_t created_at = 0;
};

struct AuthCode {
    std::string code;
    std::string client_id;
    std::string account_id;
    std::string redirect_uri;
    std::string scope;
    std::string code_challenge;
    int64_t expires_at = 0;
    // Canonical URL of the chat server the grant is for (RFC 8707 `resource`),
    // or empty for a request that named none. Becomes the id_token's `aud`.
    std::string resource;
    // OIDC nonce from the authorization request, echoed into the id_token.
    std::string nonce;
    // Non-zero once the code was exchanged (audit I-9). The row is kept until
    // it expires so a replay is recognised and can revoke what it bought.
    int64_t redeemed_at = 0;
};

enum class CodeClaim {
    Claimed,          // this caller redeems it
    AlreadyRedeemed,  // a replay: see revoke_auth_code_grant()
    Unknown,
};

struct RefreshToken {
    // The bearer value on write and lookup; SHA-256 of it at rest, and in
    // anything read back from the store.
    std::string token;
    std::string client_id;
    std::string account_id;
    std::string scope;
    int64_t expires_at = 0;
    // Every token rotated out of one authorization-code grant shares a family
    // (security audit H4 / L4). The family is what the user sees and revokes
    // in the portal, what a replayed token kills, and what carries the
    // absolute expiry that rotation cannot extend.
    std::string family_id;
    int64_t family_expires_at = 0;
    int64_t created_at = 0;
    // Non-zero once this token has been exchanged for its successor. The row
    // is kept until it expires so a second presentation is recognised as a
    // replay rather than as an unknown token.
    int64_t replaced_at = 0;
    // Hash of the token that replaced this one (audit I-16).
    std::string replaced_by;
    // Audit I2-1: the successor's raw value, sealed under a key derived from
    // THIS token's raw value (which the store never holds), so a retry of
    // this token inside the grace window gets the very same successor back
    // and nobody holding only the database can open it. Wiped as soon as the
    // successor is used and by the sweep once the grace window is over.
    std::string successor_sealed;
};

// Upper bound of [auth] refresh_reuse_grace_seconds (Config clamps to it).
// The sweep wipes sealed successors older than this.
inline constexpr int64_t kMaxRefreshGraceSeconds = 120;

enum class RotateResult {
    Rotated,  // old token retired, replacement stored
    Reused,   // old token had already been rotated: the family was revoked
    // The token immediately before the live one came back inside the grace
    // window while its successor was still unused (audit I-16). The caller
    // is handed that SAME successor (audit I2-1), however many times the
    // retry comes: the family never has more than one live token.
    RetriedInGrace,
    Invalid,  // unknown, expired, or its account is disabled
};

// Credential kinds stored in the `sessions` table. Browser session cookies and
// OIDC access tokens live in the same table but are NOT interchangeable: an
// access token minted for /userinfo must never authenticate the account portal.
namespace token_type {
inline constexpr const char* kBrowserSession = "session";
inline constexpr const char* kOidcAccess = "oidc_access";
} // namespace token_type

struct Session {
    // The bearer value on write and lookup. The table stores SHA-256 of it
    // (security audit L5), so rows read back carry the hash, not the token.
    std::string session_id;
    std::string account_id;
    int64_t created_at = 0;
    int64_t expires_at = 0;
    // Which credential kind this row is. Defaults to a browser session so that
    // any caller that forgets to set it gets the more restricted OIDC checks
    // failing closed rather than the portal checks passing open.
    std::string token_type = token_type::kBrowserSession;
    // OAuth scope granted to this credential. Empty for browser sessions,
    // which are not scope-limited.
    std::string scope;
    // Issuing OAuth client, for OIDC access tokens only.
    std::string client_id;
    // The refresh-token family (grant) an OIDC access token was minted from,
    // so revoking the grant ends its access tokens too (audit I2-4). Written,
    // not read back.
    std::string family_id;
    // Browser sessions only (audit 3: the list could not tell sessions
    // apart). A short description of the browser ("Firefox on Windows"),
    // never the raw User-Agent, and the sign-in address coarsened to /24 or
    // /64 (redact_ip_for_log).
    std::string device;
    std::string ip;
};

// What an authorization-code redemption stores (see redeem_auth_code()).
struct CodeRedemption {
    RefreshToken refresh;           // first token of a new family (raw value)
    Session access;                 // its access token (raw value)
    // Canonical URL of the chat server the consent page named, or empty. It
    // becomes the new family's consent (audit I2-2).
    std::string consented_resource;
    // Optional: a refresh token (raw) the client already holds for the same
    // account and client. When it is live, the new family inherits that
    // family's server consents and the old family is ended, so an app that
    // signs in to a second server through the browser keeps the first one.
    // Anything else (unknown, retired, another account or client) is ignored.
    std::string carry_from_refresh_token;
};

struct RedeemResult {
    CodeClaim claim = CodeClaim::Unknown;
    bool carried = false;  // consents were inherited from carry_from_refresh_token
};

// A pending user-facing consent decision for an authorization request.
struct ConsentRequest {
    std::string token;
    std::string session_id;   // browser session the request is bound to
    std::string account_id;
    std::string client_id;
    std::string redirect_uri;
    std::string scope;
    std::string state;
    std::string code_challenge;
    int64_t expires_at = 0;
    std::string resource;     // see AuthCode::resource
    std::string nonce;
    // When the prompt was answered, or 0 while it is still pending. An
    // answered prompt is kept, not deleted, until it expires: see
    // ConsentDecision below for why.
    int64_t consumed_at = 0;
};

// Why a consent POST was not turned into an authorization code.
//
// These used to be one outcome — "consume_consent_request returned nothing" —
// and therefore one 403 saying "Authorization request does not belong to this
// session". Three quite different things reach that line, only one of them is
// an attack, and the person who hit it could not act on any of the advice the
// message implied. Telling them apart costs nothing and is the difference
// between a dead end and a recoverable sign-in.
enum class ConsentOutcome {
    Granted,         // the prompt was pending, and is now this caller's to spend
    Unknown,         // no such token: forged, or swept after expiring long ago
    SessionMismatch, // a real prompt, but not this browser session's — the CSRF case
    AlreadyAnswered, // this session's prompt, answered already (a resubmitted form)
    Expired,         // this session's prompt, but it sat unanswered too long
    // Not this session's prompt, but this ACCOUNT's: the browser signed in
    // again while the page was open, so the cookie now names a different
    // session than the one the prompt was issued to.
    //
    // This is a real thing that happens to honest users — a session that
    // expired in another tab, a re-login, or (the case that produced it here)
    // a client that opened two authorization flows, the second of which drove
    // a second login 1.05 s after the first and replaced the cookie. It is NOT
    // a reason to honour the prompt: only the session that was SHOWN a page
    // may approve it, and that is the whole CSRF property. It is a reason to
    // say what happened and re-ask, which costs one tap instead of a dead end.
    SessionSuperseded,
};

// The verdict plus, when the caller can prove the prompt is theirs, the
// request itself. Deliberately NOT populated for Unknown or SessionMismatch:
// a caller who cannot prove it owns the prompt learns nothing about it, not
// even the client or the redirect it names. SessionSuperseded DOES carry it,
// because there the caller is authenticated as the very account the prompt
// belongs to — it learns nothing it could not learn by reading its own
// authorization request.
struct ConsentDecision {
    ConsentOutcome outcome = ConsentOutcome::Unknown;
    std::optional<ConsentRequest> request;
};

struct TotpInfo {
    std::string secret;
    bool enabled = false;
    std::string backup_codes_json;
};

class IdentityStore {
public:
    explicit IdentityStore(const std::string& db_path);
    ~IdentityStore();

    IdentityStore(const IdentityStore&) = delete;
    IdentityStore& operator=(const IdentityStore&) = delete;

    void initialize();

    // Accounts
    bool create_account(const Account& account);
    std::optional<Account> get_account_by_id(const std::string& id);
    std::optional<Account> get_account_by_username(const std::string& username);
    bool update_account(const Account& account);
    // Never on a deleted account (a tombstone holds no password).
    bool update_password_hash(const std::string& id, const std::string& password_hash);
    // Newest first. `search` keeps accounts whose username, email or display
    // name contains it (ASCII case ignored); empty means all of them.
    std::vector<Account> list_accounts(int limit = 100, int offset = 0, const std::string& search = "");
    int64_t count_accounts(const std::string& search = "");
    // Marks the account disabled and, in the same transaction, deletes every
    // credential it holds: browser sessions, access tokens, refresh tokens,
    // pending auth codes, consent requests and 2FA login tokens. False when
    // the account does not exist.
    bool disable_account(const std::string& id);
    // Audit I-12, in one transaction: blanks the account's personal data
    // (email, password hash, display name, avatar, admin flag), marks it
    // deleted and disabled, ends every credential (sessions, access and
    // refresh tokens, auth codes, login tokens, consent prompts), and deletes
    // its 2FA secret and backup codes, SSO links and server list. Irreversible;
    // enable_account() refuses a deleted account. NoSuchAccount when there is
    // no such account or it was already deleted; LastAdmin (nothing changed)
    // when it is the only enabled administrator left (audit I2-4) — the
    // check and the delete are one transaction.
    enum class DeleteAccountResult { Deleted, NoSuchAccount, LastAdmin };
    DeleteAccountResult delete_account(const std::string& id);
    // True when `id` is an administrator and no other enabled, undeleted
    // account is one.
    bool is_last_admin(const std::string& id);
    // Grants or revokes the administrator flag (audit 3, M3: nothing could
    // make an account an administrator). Revoking is refused, nothing
    // changed, when `id` is the last enabled administrator; granting is
    // refused for a deleted account. One transaction.
    enum class SetAdminResult { Changed, Unchanged, NoSuchAccount, Deleted, LastAdmin };
    SetAdminResult set_admin(const std::string& id, bool admin);
    // Makes `id` an administrator when it is the first account this database
    // ever held and no administrator exists, so a fresh deployment's first
    // sign-up can manage it. Atomic; true when it promoted.
    bool promote_if_first_account(const std::string& id);
    bool enable_account(const std::string& id);
    // Account id whose username_skeleton equals `skeleton`, if any.
    std::optional<std::string> find_account_by_username_skeleton(const std::string& skeleton);
    // True when another account (not `except_account_id`) already uses `email`.
    bool email_in_use(const std::string& email, const std::string& except_account_id = "");

    // Ends everything an account is signed in with except the browser session
    // `keep_session_id` (raw value; may be empty to keep nothing): sessions,
    // access tokens, refresh tokens, auth codes, consent requests and login
    // tokens. Returns the number of browser sessions and refresh-token
    // families ended. Used on password change, 2FA changes and "sign out
    // everywhere" (security audit H4).
    int revoke_account_credentials(const std::string& account_id,
                                   const std::string& keep_session_id = "");

    // OAuth clients
    bool create_oauth_client(const OAuthClient& client);
    std::optional<OAuthClient> get_oauth_client(const std::string& client_id);
    std::vector<OAuthClient> list_oauth_clients();
    bool update_oauth_client_redirect_uris(const std::string& client_id, const std::string& redirect_uris_json);

    // Auth codes
    bool store_auth_code(const AuthCode& code);
    std::optional<AuthCode> get_auth_code(const std::string& code);
    void delete_auth_code(const std::string& code);
    // Atomically fetches and deletes an unredeemed authorization code inside
    // a single transaction, so two concurrent redemptions cannot both succeed.
    std::optional<AuthCode> consume_auth_code(const std::string& code);
    // Audit I-9 / I2-4: the token endpoint reads the code with
    // get_auth_code(), checks the client and PKCE, and only then redeems it
    // here — so a wrong verifier no longer burns the code. In ONE
    // transaction this claims the code, records what it bought, and stores
    // the new grant: its first refresh token, its access token, and its
    // consent for the code's chat server (I2-2). Of two concurrent
    // redemptions exactly one gets Claimed; the other gets AlreadyRedeemed
    // and, in the same transaction, revokes the winner's whole grant (the
    // family and every access token it minted, refreshes included) — which
    // the winner has always finished storing by then (RFC 6749 4.1.2).
    RedeemResult redeem_auth_code(const std::string& code, const CodeRedemption& redemption);
    void delete_expired_auth_codes();

    // Refresh tokens
    bool store_refresh_token(const RefreshToken& token);
    // Includes rotated-out rows (replaced_at != 0) so the caller can see a
    // replay; excludes tokens whose account is disabled.
    std::optional<RefreshToken> get_refresh_token(const std::string& token);
    void delete_refresh_token(const std::string& token);
    // Retires `old_token` and stores `replacement` in one transaction, so two
    // concurrent refreshes of one token cannot both succeed and fork it
    // (security audit L4). Presenting a token that was already rotated
    // revokes its whole family: one of the two presenters is not the client.
    // Except (audit I-16) within `grace_seconds` of its rotation and only
    // while its successor is still unused: then it is a retry — refreshes
    // racing, or a reply lost — and gets RetriedInGrace with the existing
    // successor's raw value in `*successor_out` (audit I2-1: idempotent, no
    // second chain). If that value cannot be recovered, the unused successor
    // is replaced by `replacement` instead, so still only one chain lives.
    // On Rotated, `*successor_out` is `replacement.token`.
    RotateResult rotate_refresh_token(const std::string& old_token, const RefreshToken& replacement,
                                      int64_t grace_seconds = 0,
                                      std::string* successor_out = nullptr);
    // Deletes the family `token` belongs to (RFC 7009 revocation), and the
    // access tokens minted from it.
    void revoke_refresh_token_family(const std::string& token);
    // The live token of each family, newest first (one per family, even
    // while a grace retry has left two).
    std::vector<RefreshToken> list_refresh_tokens_for_account(const std::string& account_id);
    bool delete_refresh_family(const std::string& account_id, const std::string& family_id);
    // Forgets sealed successors (RefreshToken::successor_sealed) of tokens
    // retired more than `grace_seconds` ago. Part of sweep_expired().
    void wipe_stale_successors(int64_t grace_seconds);
    // Drops family_consents rows whose family has no tokens left.
    void delete_orphaned_family_consents();

    // Sessions / access tokens
    bool create_session(const Session& session);
    // Unfiltered lookup. Prefer the typed accessors below in request handlers:
    // they filter in SQL and therefore cannot be misused by forgetting a check.
    std::optional<Session> get_session(const std::string& session_id);
    // Browser session cookies only — the credential the account portal trusts.
    std::optional<Session> get_browser_session(const std::string& session_id);
    // OIDC access tokens only — never valid as a portal credential.
    std::optional<Session> get_oidc_access_token(const std::string& token);
    void delete_session(const std::string& session_id);
    // Deletes by the value stored in the table (the hash, as returned by
    // list_sessions_for_account), scoped to the owning account.
    bool delete_stored_session(const std::string& account_id, const std::string& stored_id);
    void delete_expired_sessions();
    // Browser sessions only; access tokens are not user-visible "sessions".
    std::vector<Session> list_sessions_for_account(const std::string& account_id);

    // TOTP
    // `backup_codes` are the plaintext codes shown to the user once; they are
    // hashed before being written and are not recoverable from the database.
    void set_totp_secret(const std::string& account_id, const std::string& secret,
                         const std::vector<std::string>& backup_codes);
    std::optional<TotpInfo> get_totp(const std::string& account_id);
    // Replaces the backup codes of an ENABLED second factor (regeneration);
    // false when the account has none enabled.
    bool replace_backup_codes(const std::string& account_id,
                              const std::vector<std::string>& backup_codes);
    void enable_totp(const std::string& account_id);
    void disable_totp(const std::string& account_id);
    // Records `step` as the account's last accepted TOTP time-step, only if
    // it is later than the one already recorded. False means the step (or a
    // later one) was already used: the code is a replay (security audit M2).
    bool accept_totp_step(const std::string& account_id, uint64_t step);
    // Verifies and consumes a single backup code atomically (one transaction),
    // so the same code cannot be redeemed twice by concurrent requests.
    bool consume_backup_code(const std::string& account_id, const std::string& code);

    // Login tokens (temporary 5min tokens for 2FA flow)
    void create_login_token(const std::string& token, const std::string& account_id, int64_t expires_at);
    std::optional<std::string> validate_login_token(const std::string& token);
    void delete_login_token(const std::string& token);
    // Increments the failure counter for a login token and destroys the token
    // once max_attempts is reached. Returns true when the token was destroyed.
    bool record_login_token_failure(const std::string& token, int max_attempts);
    void delete_expired_login_tokens();

    // Consent requests (bound to a browser session, single use).
    // The row is spent only when `session_id` matches the session the prompt
    // was issued to, so a rejected (e.g. cross-site) decision cannot burn a
    // pending request belonging to a legitimate user.
    bool store_consent_request(const ConsentRequest& request);

    // Spends the prompt, or says precisely why it could not be spent.
    //
    // Answering a prompt marks it (consumed_at) rather than deleting it, and
    // the row is carried until it expires like any other. That is what makes
    // AlreadyAnswered distinguishable from Unknown at all: a deleted row and a
    // never-existing row look identical, which is why a resubmitted consent
    // form used to be reported as a CSRF attempt. The single-use property is
    // unchanged — only a row with consumed_at = 0 can be spent, and the update
    // that spends it is conditional on that, so two concurrent POSTs still
    // yield exactly one code.
    //
    // `session_account_id` is the account the PRESENTED session belongs to,
    // and is used for one thing: telling "you signed in again in this
    // browser" (SessionSuperseded) apart from "this is not your prompt"
    // (SessionMismatch). It never relaxes what may be spent — a prompt is
    // still spendable only by the session it was issued to. Pass empty to
    // collapse both cases into SessionMismatch.
    ConsentDecision consume_consent_request(const std::string& token,
                                            const std::string& session_id,
                                            const std::string& session_account_id = {});
    void delete_expired_consent_requests();

    // Refresh token housekeeping
    void delete_expired_refresh_tokens();

    // Runs every expiry sweep in one call. Safe to call periodically.
    void sweep_expired();

    // Server memberships — tracks which BSFChat servers a user has joined
    // so the client can restore all connections from a single identity login.
    struct ServerMembership {
        std::string id;
        std::string server_url;
        std::string server_name; // human-readable, optional
        int64_t joined_at = 0;
        // Non-zero once the user approved a first-party sign-in to this
        // server on the consent page (audit I-1); see server_signin_consented().
        int64_t consented_at = 0;
    };
    // Adds or renames a row; an empty `server_name` keeps the row's name.
    // `server_url` should be canonical (canonical_audience_url). Keeps
    // consented_at: re-adding a server from the app or the portal neither
    // grants nor withdraws a consent.
    void add_server_membership(const std::string& account_id, const std::string& server_url,
                                const std::string& server_name = "");
    // Adds a server to the account's list when one of the first-party apps
    // signs in to it through the consent page (an authorization-code grant),
    // so every device restores it, and marks the row consented. Never
    // overwrites a name the user set. False when the list is full.
    bool record_server_signin(const std::string& account_id, const std::string& server_url,
                              const std::string& server_name, size_t max_memberships);
    void remove_server_membership(const std::string& account_id, const std::string& server_url);
    std::vector<ServerMembership> list_server_memberships(const std::string& account_id);
    // Audit I-1: may a refresh token of this account mint a sign-in token
    // for `server_url` (canonical)? Only when the server is on the account's
    // list AND the row was written or confirmed by a consented sign-in. A row
    // the app or portal merely added does not count: any first-party access
    // token can write the list, and a refresh token can mint one.
    bool server_signin_consented(const std::string& account_id, const std::string& server_url);
    // Audit I2-2: consent is bound to the grant. True when THIS refresh
    // family was created by (or inherited) an authorization-code sign-in to
    // `server_url` (canonical). A refresh may mint a server token only when
    // both this and server_signin_consented() hold.
    bool family_signin_consented(const std::string& family_id, const std::string& server_url);

private:
    void exec(const std::string& sql);
    // Applies pending schema migrations. Driven by PRAGMA user_version, with a
    // belt-and-braces column-existence check so a stale version cannot brick an
    // install. Must be called with mutex_ held.
    void migrate_locked();
    bool has_column_locked(const std::string& table, const std::string& column);
    int revoke_credentials_locked(const std::string& account_id, const std::string& keep_hash);
    bool is_last_admin_locked(const std::string& id);
    // Deletes a refresh-token family and the access tokens minted from it.
    void revoke_family_locked(const std::string& family_id);

    sqlite3* db_ = nullptr;
    std::mutex mutex_;
};

} // namespace bsfchat::id
