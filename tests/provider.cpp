#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/provider.h>
#include <openssl/rand.h>

#include <array>
#include <cstdio>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string_view>

namespace {
constexpr const char *properties = "provider=default";
constexpr size_t key_bytes = 32;
constexpr size_t ed25519_signature_bytes = 64;
constexpr size_t aes_block_bytes = 16;
constexpr size_t gcm_iv_bytes = 12;
constexpr size_t tag_bytes = 16;
constexpr size_t chacha_block_bytes = 64;
constexpr size_t chacha_counter_and_nonce_bytes = 16;

void check(bool condition, const char *description) {
    if (!condition) {
        throw std::runtime_error(description);
    }
}

template<class T>
auto owned(T *ptr, void (*release)(T *)) {
    check(ptr != nullptr, "OpenSSL object allocation or fetch");
    return std::unique_ptr<T, decltype(release)>(ptr, release);
}

constexpr unsigned nibble(char digit) {
    if (digit >= '0' && digit <= '9') return static_cast<unsigned>(digit - '0');
    constexpr unsigned decimal_digits = 10;
    if (digit >= 'a' && digit <= 'f') return static_cast<unsigned>(digit - 'a') + decimal_digits;
    throw "invalid test vector";
}

template<size_t Bytes>
consteval auto hex(std::string_view digits) {
    if (digits.size() != Bytes * 2) throw "incorrect test vector length";
    std::array<unsigned char, Bytes> bytes{};
    for (auto &byte : bytes) {
        byte = static_cast<unsigned char>((nibble(digits[0]) << 4) | nibble(digits[1]));
        digits.remove_prefix(2);
    }
    return bytes;
}

using KeyBytes = std::array<unsigned char, key_bytes>;

auto private_key(const char *algorithm, const KeyBytes &seed) {
    return owned(EVP_PKEY_new_raw_private_key_ex(nullptr, algorithm, properties, seed.data(), seed.size()),
                 EVP_PKEY_free);
}

auto public_key(const char *algorithm, const KeyBytes &key) {
    return owned(EVP_PKEY_new_raw_public_key_ex(nullptr, algorithm, properties, key.data(), key.size()),
                 EVP_PKEY_free);
}

void check_public(EVP_PKEY *key, const KeyBytes &expected) {
    KeyBytes actual{};
    size_t size = actual.size();
    check(EVP_PKEY_get_raw_public_key(key, actual.data(), &size) == 1 &&
          size == actual.size() && actual == expected, "public key vector");
}

void check_x25519() {
    // RFC 7748, section 6.1. All key material in this file is public test data.
    constexpr auto alice_seed = hex<key_bytes>("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    constexpr auto alice_pk = hex<key_bytes>("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
    constexpr auto bob_seed = hex<key_bytes>("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
    constexpr auto bob_pk = hex<key_bytes>("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
    constexpr auto secret = hex<key_bytes>("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
    auto alice = private_key("X25519", alice_seed);
    auto bob = private_key("X25519", bob_seed);
    check_public(alice.get(), alice_pk);
    check_public(bob.get(), bob_pk);
    auto derive = [&](EVP_PKEY *key, const KeyBytes &remote) {
        auto peer = public_key("X25519", remote);
        auto ctx = owned(EVP_PKEY_CTX_new_from_pkey(nullptr, key, properties), EVP_PKEY_CTX_free);
        KeyBytes actual{};
        size_t size = actual.size();
        check(EVP_PKEY_derive_init(ctx.get()) == 1 &&
              EVP_PKEY_derive_set_peer(ctx.get(), peer.get()) == 1 &&
              EVP_PKEY_derive(ctx.get(), actual.data(), &size) == 1 &&
              size == actual.size() && actual == secret, "X25519 shared secret");
    };
    derive(alice.get(), bob_pk);
    derive(bob.get(), alice_pk);
    std::cout << "P01 X25519 RFC 7748 6.1: both public keys and both shared secrets OK\n";
}

void check_ed25519() {
    // RFC 8032, section 7.1, test 2.
    constexpr auto seed = hex<key_bytes>("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb");
    constexpr auto pk = hex<key_bytes>("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c");
    constexpr auto message = hex<1>("72");
    constexpr auto expected = hex<ed25519_signature_bytes>("92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
                                  "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00");
    auto key = private_key("ED25519", seed);
    check_public(key.get(), pk);
    auto signer = owned(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    std::array<unsigned char, ed25519_signature_bytes> signature{};
    size_t size = signature.size();
    check(EVP_DigestSignInit_ex(signer.get(), nullptr, nullptr, nullptr, properties, key.get(), nullptr) == 1 &&
          EVP_DigestSign(signer.get(), signature.data(), &size, message.data(), message.size()) == 1 &&
          size == signature.size() && signature == expected, "Ed25519 signature vector");
    auto peer = public_key("ED25519", pk);
    auto verify = [&](const auto &candidate) {
        auto verifier = owned(EVP_MD_CTX_new(), EVP_MD_CTX_free);
        check(EVP_DigestVerifyInit_ex(verifier.get(), nullptr, nullptr, nullptr, properties, peer.get(), nullptr) == 1,
              "Ed25519 verification initialization");
        return EVP_DigestVerify(verifier.get(), candidate.data(), candidate.size(), message.data(), message.size());
    };
    check(verify(signature) == 1, "Ed25519 verification");
    signature[0] ^= 1;
    check(verify(signature) == 0, "Ed25519 signature rejection");
    std::cout << "P01 Ed25519 RFC 8032 7.1 test 2: public key, signature, verify and rejection OK\n";
}

void check_aes_gcm() {
    constexpr KeyBytes key{};
    constexpr std::array<unsigned char, gcm_iv_bytes> iv{};
    constexpr std::array<unsigned char, aes_block_bytes> clear{};
    constexpr auto ciphertext = hex<aes_block_bytes>("cea7403d4d606b6e074ec5d3baf39d18");
    constexpr auto expected_tag = hex<tag_bytes>("d0d1c8a799996bf0265b98b5d48ab919");
    auto cipher = owned(EVP_CIPHER_fetch(nullptr, "AES-256-GCM", properties), EVP_CIPHER_free);
    auto enc = owned(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    std::array<unsigned char, aes_block_bytes> actual{};
    std::array<unsigned char, tag_bytes> tag{};
    std::array<unsigned char, EVP_MAX_BLOCK_LENGTH> tail{};
    int size = 0, final_size = 0;
    check(EVP_EncryptInit_ex2(enc.get(), cipher.get(), key.data(), iv.data(), nullptr) == 1 &&
          EVP_EncryptUpdate(enc.get(), actual.data(), &size, clear.data(), static_cast<int>(clear.size())) == 1 &&
          EVP_EncryptFinal_ex(enc.get(), tail.data(), &final_size) == 1 &&
          EVP_CIPHER_CTX_ctrl(enc.get(), EVP_CTRL_AEAD_GET_TAG, static_cast<int>(tag.size()), tag.data()) == 1 &&
          size == static_cast<int>(clear.size()) && final_size == 0 &&
          actual == ciphertext && tag == expected_tag, "AES-256-GCM encryption vector");
    auto decrypt = [&](auto candidate_tag) {
        auto dec = owned(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
        std::array<unsigned char, aes_block_bytes> decoded{};
        check(EVP_DecryptInit_ex2(dec.get(), cipher.get(), key.data(), iv.data(), nullptr) == 1 &&
              EVP_DecryptUpdate(dec.get(), decoded.data(), &size, ciphertext.data(), static_cast<int>(ciphertext.size())) == 1 &&
              EVP_CIPHER_CTX_ctrl(dec.get(), EVP_CTRL_AEAD_SET_TAG, static_cast<int>(candidate_tag.size()), candidate_tag.data()) == 1,
              "AES-256-GCM decrypt setup");
        const int valid = EVP_DecryptFinal_ex(dec.get(), tail.data(), &final_size);
        if (valid == 1) {
            check(size == static_cast<int>(clear.size()) && final_size == 0 && decoded == clear, "AES-256-GCM plaintext");
        }
        return valid;
    };
    check(decrypt(tag) == 1, "AES-256-GCM authentication");
    tag[0] ^= 1;
    check(decrypt(tag) == 0, "AES-256-GCM tag rejection");
    std::cout << "P38 AES-256-GCM: ciphertext, tag, decrypt and rejection OK (provider "
              << OSSL_PROVIDER_get0_name(EVP_CIPHER_get0_provider(cipher.get())) << ")\n";
}

void check_chacha_and_poly1305() {
    // RFC 8439, Appendix A.1 vector 1 and section 2.5.2.
    constexpr auto stream = hex<chacha_block_bytes>("76b8e0ada0f13d90405d6ae55386bd28bdd219b8a08ded1aa836efcc8b770dc7"
                                "da41597c5157488d7724e03fb8d84a376a43b8f41518a11cc387b669b2ee6586");
    const KeyBytes key{};
    const std::array<unsigned char, chacha_counter_and_nonce_bytes> iv{};
    const std::array<unsigned char, chacha_block_bytes> zeros{};
    std::array<unsigned char, chacha_block_bytes> output{};
    std::array<unsigned char, EVP_MAX_BLOCK_LENGTH> tail{};
    auto cipher = owned(EVP_CIPHER_fetch(nullptr, "CHACHA20", properties), EVP_CIPHER_free);
    auto ctx = owned(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    int size = 0, final_size = 0;
    check(EVP_EncryptInit_ex2(ctx.get(), cipher.get(), key.data(), iv.data(), nullptr) == 1 &&
          EVP_EncryptUpdate(ctx.get(), output.data(), &size, zeros.data(), static_cast<int>(zeros.size())) == 1 &&
          EVP_EncryptFinal_ex(ctx.get(), tail.data(), &final_size) == 1 &&
          size == static_cast<int>(output.size()) && final_size == 0 && output == stream, "ChaCha20 block");
    std::cout << "P38 ChaCha20 RFC 8439 block OK\n";
    std::cout.flush();

    constexpr auto tag_key = hex<key_bytes>("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b");
    constexpr auto expected = hex<tag_bytes>("a8061dc1305136c6c22b8baf0c0127a9");
    constexpr std::string_view message = "Cryptographic Forum Research Group";
    // Use the two-part signing API used by the SSH packet layer.
    auto mac_key = private_key("POLY1305", tag_key);
    auto mac = owned(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    std::array<unsigned char, tag_bytes> tag{};
    size_t written = tag.size();
    check(EVP_DigestSignInit(mac.get(), nullptr, nullptr, nullptr, mac_key.get()) == 1 &&
          EVP_DigestSignUpdate(mac.get(), message.substr(0, 4).data(), 4) == 1 &&
          EVP_DigestSignUpdate(mac.get(), message.substr(4).data(), message.substr(4).size()) == 1 &&
          EVP_DigestSignFinal(mac.get(), tag.data(), &written) == 1 &&
          written == tag.size() && tag == expected, "Poly1305 tag");
    std::cout << "P38 Poly1305 RFC 8439 tag OK\n";
}

template<class T>
void availability(const char *name, T *object, void (*release)(T *)) {
    const std::unique_ptr<T, decltype(release)> fetched(object, release);
    std::cout << "P38 default provider fetch " << name << ": " << (fetched ? "available" : "unavailable") << '\n';
    ERR_clear_error();
}
} // namespace

int main() {
    try {
        std::cout.exceptions(std::ios::badbit | std::ios::failbit);
        std::cout << "Headers: " << OPENSSL_VERSION_TEXT << "\nRuntime: " << OpenSSL_version(OPENSSL_VERSION)
                  << '\n' << OpenSSL_version(OPENSSL_PLATFORM) << '\n' << OpenSSL_version(OPENSSL_BUILT_ON)
                  << '\n' << OpenSSL_version(OPENSSL_CFLAGS) << '\n';
        check_x25519();
        check_ed25519();
        check_aes_gcm();
        check_chacha_and_poly1305();
        KeyBytes sample{};
        check(RAND_bytes(sample.data(), static_cast<int>(sample.size())) == 1, "RAND_bytes");
        std::cout << "P38 RAND_bytes(32): OK\n";
        availability("ML-KEM-768", EVP_KEM_fetch(nullptr, "ML-KEM-768", properties), EVP_KEM_free);
        availability("SNTRUP761", EVP_KEM_fetch(nullptr, "SNTRUP761", properties), EVP_KEM_free);
        availability("bcrypt-pbkdf", EVP_KDF_fetch(nullptr, "bcrypt-pbkdf", properties), EVP_KDF_free);
        availability("SSHKDF", EVP_KDF_fetch(nullptr, "SSHKDF", properties), EVP_KDF_free);
        std::cout.flush();
        return 0;
    } catch (const std::exception &error) {
        std::cerr << "Provider test failed: " << error.what() << '\n';
        ERR_print_errors_fp(stderr);
        return 1;
    } catch (...) {
        std::cerr << "Unexpected exception in provider test\n";
        return 1;
    }
}
