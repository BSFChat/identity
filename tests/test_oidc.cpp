#include <gtest/gtest.h>
#include "crypto/KeyManager.h"
#include "TempPaths.h"

#include <bsfchat/JwtUtils.h>
#include <nlohmann/json.hpp>
#include <filesystem>
#include <chrono>
#include <fstream>
#include <iterator>

using namespace bsfchat::id;
using json = nlohmann::json;

namespace {

int64_t now_seconds() {
    return std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
}

} // namespace

class OidcTest : public ::testing::Test {
protected:
    void SetUp() override {
        // Per-process temp directory for keys: ctest -j4 runs each test
        // as its own process over the same binary, so a fixed path means
        // one process wipes the keys another is loading.
        test_keys_dir = bsfchat::test::unique_temp_dir("bsfchat_id_test_keys");
        key_manager = std::make_unique<KeyManager>(test_keys_dir.string());
    }

    void TearDown() override {
        std::filesystem::remove_all(test_keys_dir);
    }

    std::filesystem::path test_keys_dir;
    std::unique_ptr<KeyManager> key_manager;
};

TEST_F(OidcTest, KeyManagerGeneratesKeys) {
    EXPECT_FALSE(key_manager->get_public_key().empty());
    // The RFC 7638 thumbprint: 32 bytes of SHA-256, base64url, unpadded.
    EXPECT_EQ(key_manager->get_key_id().size(), 43u);
    EXPECT_NE(key_manager->get_key_id(), KeyManager::kLegacyKeyId);
}

// A replaced key gets a new kid, so a chat server holding the old JWKS sees an
// unknown kid and refetches at once instead of failing every sign-in until its
// six-hourly refresh.
TEST_F(OidcTest, KeyIdFollowsTheKey) {
    auto kid_1 = key_manager->get_key_id();
    EXPECT_EQ(KeyManager(test_keys_dir.string()).get_key_id(), kid_1) << "same key, different kid";

    // Replace the private key and leave the old public.pem behind, as an
    // operator swapping keys by hand might.
    auto other_dir = bsfchat::test::unique_temp_dir("bsfchat_id_test_keys_other");
    std::string other_private;
    {
        KeyManager other(other_dir.string());
        std::ifstream f(other_dir / "private.pem");
        other_private.assign(std::istreambuf_iterator<char>(f), {});
        EXPECT_NE(other.get_key_id(), kid_1);
    }
    std::filesystem::remove_all(other_dir);
    {
        std::ofstream f(test_keys_dir / "private.pem", std::ios::trunc);
        f << other_private;
    }
    KeyManager replaced(test_keys_dir.string());
    EXPECT_NE(replaced.get_key_id(), kid_1);
    EXPECT_NE(replaced.get_public_key(), key_manager->get_public_key()) << "stale public.pem published";

    bsfchat::JwtClaims claims;
    claims.sub = "user-123";
    claims.iss = "http://localhost:8480";
    claims.aud = "test-client";
    claims.iat = now_seconds();
    claims.exp = claims.iat + 300;
    auto token = replaced.sign_token(claims);
    EXPECT_TRUE(bsfchat::jwt_verify(token, replaced.get_public_key(), "http://localhost:8480").has_value());

    // public.pem missing altogether: derived from the private key, not fatal.
    std::filesystem::remove(test_keys_dir / "public.pem");
    EXPECT_EQ(KeyManager(test_keys_dir.string()).get_key_id(), replaced.get_key_id());
}

TEST_F(OidcTest, KeyManagerLoadsExistingKeys) {
    auto pub_key_1 = key_manager->get_public_key();

    // Create a new KeyManager pointing to the same directory
    auto key_manager_2 = std::make_unique<KeyManager>(test_keys_dir.string());
    EXPECT_EQ(key_manager_2->get_public_key(), pub_key_1);
}

TEST_F(OidcTest, SignAndVerifyToken) {
    auto now = now_seconds();

    bsfchat::JwtClaims claims;
    claims.sub = "user-123";
    claims.iss = "http://localhost:8480";
    claims.aud = "test-client";
    claims.iat = now;
    claims.exp = now + 3600;
    claims.name = "Test User";
    claims.email = "test@example.com";

    auto token = key_manager->sign_token(claims);
    EXPECT_FALSE(token.empty());

    // Verify using the protocol library
    auto verified = bsfchat::jwt_verify(token, key_manager->get_public_key(), "http://localhost:8480");
    ASSERT_TRUE(verified.has_value());
    EXPECT_EQ(verified->sub, "user-123");
    EXPECT_EQ(verified->iss, "http://localhost:8480");
    EXPECT_EQ(verified->aud, "test-client");
    EXPECT_EQ(verified->name.value_or(""), "Test User");
    EXPECT_EQ(verified->email.value_or(""), "test@example.com");
}

TEST_F(OidcTest, ExpiredTokenFailsVerification) {
    auto now = now_seconds();

    bsfchat::JwtClaims claims;
    claims.sub = "user-456";
    claims.iss = "http://localhost:8480";
    claims.aud = "test-client";
    claims.iat = now - 7200;
    claims.exp = now - 3600; // expired 1 hour ago

    auto token = key_manager->sign_token(claims);
    EXPECT_FALSE(token.empty());

    auto verified = bsfchat::jwt_verify(token, key_manager->get_public_key(), "http://localhost:8480");
    EXPECT_FALSE(verified.has_value());
}

TEST_F(OidcTest, WrongIssuerFailsVerification) {
    auto now = now_seconds();

    bsfchat::JwtClaims claims;
    claims.sub = "user-789";
    claims.iss = "http://localhost:8480";
    claims.aud = "test-client";
    claims.iat = now;
    claims.exp = now + 3600;

    auto token = key_manager->sign_token(claims);

    auto verified = bsfchat::jwt_verify(token, key_manager->get_public_key(), "http://wrong-issuer:8480");
    EXPECT_FALSE(verified.has_value());
}

TEST_F(OidcTest, JwksFormat) {
    auto jwks = key_manager->get_jwks();

    ASSERT_TRUE(jwks.contains("keys"));
    ASSERT_TRUE(jwks["keys"].is_array());
    // The key under its thumbprint kid, and the same key under the name every
    // token carried before, so tokens issued just before an upgrade verify.
    ASSERT_EQ(jwks["keys"].size(), 2u);
    EXPECT_EQ(jwks["keys"][1]["kid"], KeyManager::kLegacyKeyId);
    EXPECT_EQ(jwks["keys"][1]["n"], jwks["keys"][0]["n"]);

    auto& key = jwks["keys"][0];
    EXPECT_EQ(key["kty"], "RSA");
    EXPECT_EQ(key["kid"], key_manager->get_key_id());
    EXPECT_EQ(key["use"], "sig");
    EXPECT_EQ(key["alg"], "RS256");
    EXPECT_TRUE(key.contains("n"));
    EXPECT_TRUE(key.contains("e"));
}

TEST_F(OidcTest, DiscoveryDocumentFormat) {
    // Test the structure that the OIDC discovery endpoint would return
    std::string issuer = "http://localhost:8480";
    json discovery = {
        {"issuer", issuer},
        {"authorization_endpoint", issuer + "/authorize"},
        {"token_endpoint", issuer + "/token"},
        {"userinfo_endpoint", issuer + "/userinfo"},
        {"jwks_uri", issuer + "/jwks"},
        {"scopes_supported", json::array({"openid", "profile", "email"})},
        {"response_types_supported", json::array({"code"})},
        {"grant_types_supported", json::array({"authorization_code", "refresh_token"})},
        {"id_token_signing_alg_values_supported", json::array({"RS256"})}
    };

    EXPECT_EQ(discovery["issuer"], issuer);
    EXPECT_EQ(discovery["authorization_endpoint"], issuer + "/authorize");
    EXPECT_EQ(discovery["token_endpoint"], issuer + "/token");
    EXPECT_TRUE(discovery["scopes_supported"].is_array());
    EXPECT_EQ(discovery["scopes_supported"].size(), 3u);
}
