#pragma once

#include <bsfchat/JwtUtils.h>
#include <nlohmann/json.hpp>
#include <string>

namespace bsfchat::id {

class KeyManager {
public:
    // Initialize key manager with path to keys directory.
    // Generates new RSA keypair on first run, loads existing on subsequent runs.
    explicit KeyManager(const std::string& keys_path);

    // Sign JWT claims and return the encoded token string.
    std::string sign_token(const bsfchat::JwtClaims& claims) const;

    // The key this process signs with, under its own kid and, for now, also
    // under kLegacyKeyId (see there).
    nlohmann::json get_jwks() const;

    // Get the public key in PEM format.
    const std::string& get_public_key() const { return public_key_pem_; }

    // Get the key ID used for signing.
    const std::string& get_key_id() const { return key_id_; }

    // Every key used to be published under this one name, so a chat server
    // holding the old key saw nothing new after the key was replaced and
    // refused every sign-in until its 6-hour refresh. The kid is now the
    // key's RFC 7638 thumbprint. This name stays in the JWKS so a token signed
    // just before the upgrade (or after a rollback) still finds its key on a
    // chat server that has refetched.
    static constexpr const char* kLegacyKeyId = "bsfchat-id-1";

private:
    void load_or_generate(const std::string& keys_path);

    std::string private_key_pem_;
    std::string public_key_pem_;
    std::string key_id_;
};

} // namespace bsfchat::id
