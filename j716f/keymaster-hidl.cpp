// A small C ABI around the phone's HIDL Keymaster 4.1 service.  Skyward's
// AIDL KeyMint client cannot reach a vendor that only carries Keymaster 4.1
// HIDL; this library applies the same KeyMint-to-Keymaster translation that
// Keystore2's km_compat does (the 8-byte "pKMblob" prefix and the AIDL
// authorization tags), and exposes only the operations data decryption
// needs.  It is loaded with dlopen by skyward-crypto; the Java/C++ ABI stays
// inside this library.

#include <android/hardware/keymaster/4.1/IKeymasterDevice.h>
#include <android/hardware/keymaster/4.0/types.h>
#include <keymasterV4_0/keymaster_tags.h>

#include <android/hidl/base/1.0/IBase.h>
#include <hidl/HidlSupport.h>
#include <hidl/Status.h>

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <exception>
#include <fcntl.h>
#include <string>
#include <unistd.h>
#include <vector>

using android::hardware::hidl_vec;
using android::sp;
namespace KMV4 = ::android::hardware::keymaster::V4_0;
namespace KMV41 = ::android::hardware::keymaster::V4_1;

namespace {

constexpr size_t kKeyBlobPrefixSize = 8;
constexpr size_t kErrLen = 512;
constexpr uint32_t kMacLength = 128;
const char kKeyBlobMagic[7] = {'p', 'K', 'M', 'b', 'l', 'o', 'b'};
const char kStageFile[] = "/metadata/skyward-data-stage";

// Leave the step at which the key work stands on the unencrypted metadata
// partition.  A secure-world reset may reboot the tablet before a userspace
// log is written; the next recovery start prints this line in its log.
void mark_stage(const char* stage) {
    int fd = ::open(kStageFile, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return;
    const char* p = stage;
    size_t left = std::strlen(stage);
    while (left > 0) {
        ssize_t n = ::write(fd, p, left);
        if (n <= 0) break;
        p += n;
        left -= static_cast<size_t>(n);
    }
    ::close(fd);
}

struct PrefixResult {
    std::vector<uint8_t> blob;
    bool software;
    bool prefixed;
};

PrefixResult remove_prefix(const uint8_t* key, size_t len) {
    if (len >= kKeyBlobPrefixSize && std::memcmp(key, kKeyBlobMagic, sizeof(kKeyBlobMagic)) == 0 &&
        (key[kKeyBlobPrefixSize - 1] == 0 || key[kKeyBlobPrefixSize - 1] == 1)) {
        return PrefixResult{std::vector<uint8_t>(key + kKeyBlobPrefixSize, key + len),
                            key[kKeyBlobPrefixSize - 1] == 1, true};
    }
    return PrefixResult{std::vector<uint8_t>(key, key + len), false, false};
}

void set_error(char* err, size_t cap, const std::string& message) {
    if (!err || cap == 0) return;
    std::snprintf(err, cap, "%s", message.c_str());
}

std::string hidl_call_error(const char* what) {
    return std::string(what) + " failed";
}

template <typename T>
hidl_vec<T> vector_data(const std::vector<T>& values) {
    hidl_vec<T> out;
    out.resize(values.size());
    for (size_t i = 0; i < values.size(); ++i) out[i] = values[i];
    return out;
}

hidl_vec<uint8_t> blob_data(const uint8_t* data, size_t len) {
    hidl_vec<uint8_t> out;
    out.setToExternal(const_cast<uint8_t*>(data), len);
    return out;
}

bool make_gcm_params(const uint8_t* app_id, size_t app_id_len, const uint8_t* nonce,
                     size_t nonce_len, std::vector<KMV4::KeyParameter>* out) {
    if (!out) return false;
    using namespace ::android::hardware::keymaster::V4_0;
    // Keystore2's createOperation removes TAG_PURPOSE before it calls the
    // device, because some Keymaster implementations reject it in the
    // parameter list.  Encryption parameters that are part of the key, such
    // as padding, are not sent for a GCM operation either; this mirrors
    // TWRP's KeyStorage::beginParams and decryptWithKeymasterKey.
    out->push_back(Authorization(TAG_BLOCK_MODE, BlockMode::GCM));
    out->push_back(Authorization(TAG_MAC_LENGTH, kMacLength));
    if (app_id_len > 0) {
        out->push_back(Authorization(TAG_APPLICATION_ID, blob_data(app_id, app_id_len)));
    }
    out->push_back(Authorization(TAG_NONCE, blob_data(nonce, nonce_len)));
    return true;
}

std::string describe_error(KMV4::ErrorCode error) {
    char buf[48];
    std::snprintf(buf, sizeof(buf), "Keymaster error %d", static_cast<int>(error));
    return buf;
}

sp<KMV41::IKeymasterDevice> service() {
    return KMV41::IKeymasterDevice::getService("default");
}

KMV4::HardwareAuthToken auth_token(const uint32_t present, uint64_t challenge, uint64_t user,
                                   uint64_t authenticator, uint32_t kind, uint64_t when,
                                   const uint8_t* mac, size_t mac_len) {
    KMV4::HardwareAuthToken token{};
    if (!present) return token;
    token.challenge = challenge;
    token.userId = user;
    token.authenticatorId = authenticator;
    token.authenticatorType = static_cast<KMV4::HardwareAuthenticatorType>(kind);
    token.timestamp = when;
    token.mac.resize(mac_len);
    if (mac_len) std::memcpy(token.mac.data(), mac, mac_len);
    return token;
}

// A single gcm-decrypt operation.  Both the key blob and any blob returned by
// a previous operation may carry Keystore2's 8-byte prefix; HIDL Keymaster
// itself never sees that prefix.
bool decrypt_gcm(const sp<KMV41::IKeymasterDevice>& device, const std::vector<uint8_t>& key_blob,
                 const std::vector<KMV4::KeyParameter>& params,
                 const KMV4::HardwareAuthToken& auth, const uint8_t* body, size_t body_len,
                 std::vector<uint8_t>* plain, KMV4::ErrorCode* error) {
    using namespace ::android::hardware::keymaster::V4_0;
    hidl_vec<KeyParameter> hidl_params = vector_data(params);
    hidl_vec<uint8_t> hidl_key;
    hidl_key.resize(key_blob.size());
    std::memcpy(hidl_key.data(), key_blob.data(), key_blob.size());

    ErrorCode ec = ErrorCode::UNKNOWN_ERROR;
    uint64_t handle = 0;
    mark_stage("gcm: begin");
    auto ret = device->begin(KeyPurpose::DECRYPT, hidl_key, hidl_params, auth,
                             [&](ErrorCode e, const hidl_vec<KeyParameter>&, uint64_t h) {
                                 ec = e;
                                 handle = h;
                             });
    if (!ret.isOk()) {
        mark_stage("gcm: begin transaction failed");
        *error = ErrorCode::UNKNOWN_ERROR;
        return false;
    }
    if (ec != ErrorCode::OK) {
        mark_stage("gcm: begin refused");
        *error = ec;
        return false;
    }
    mark_stage("gcm: begin ok");

    // The service may consume the input in more than one update.  Give it the
    // rest until it has taken everything, and collect every output chunk.  An
    // implementation that does not consume the final bytes leaves them to
    // finish, as Keystore2's km_compat does with an update buffer.
    size_t at = 0;
    std::vector<uint8_t> pending;
    while (at < body_len) {
        mark_stage("gcm: update");
        uint32_t consumed = 0;
        ErrorCode uec = ErrorCode::UNKNOWN_ERROR;
        hidl_vec<uint8_t> chunk;
        chunk.resize(body_len - at);
        std::memcpy(chunk.data(), body + at, body_len - at);
        HardwareAuthToken no_auth{};
        VerificationToken no_verify{};
        auto uret = device->update(handle, hidl_vec<KeyParameter>{}, chunk, no_auth, no_verify,
                                   [&](ErrorCode e, uint32_t c, const hidl_vec<KeyParameter>&,
                                       const hidl_vec<uint8_t>& out) {
                                       uec = e;
                                       consumed = c;
                                       plain->insert(plain->end(), out.begin(), out.end());
        });
        if (!uret.isOk() || uec != ErrorCode::OK) {
            mark_stage("gcm: update failed");
            *error = uret.isOk() ? uec : ErrorCode::UNKNOWN_ERROR;
            device->abort(handle);
            return false;
        }
        if (consumed == 0) {
            pending.assign(body + at, body + body_len);
            at = body_len;
            break;
        }
        if (consumed > body_len - at) {
            mark_stage("gcm: update overran");
            *error = ErrorCode::UNKNOWN_ERROR;
            device->abort(handle);
            return false;
        }
        at += consumed;
    }

    ErrorCode fec = ErrorCode::UNKNOWN_ERROR;
    HardwareAuthToken no_auth{};
    VerificationToken no_verify{};
    hidl_vec<uint8_t> finish_input;
    finish_input.resize(pending.size());
    if (!pending.empty()) std::memcpy(finish_input.data(), pending.data(), pending.size());
    mark_stage("gcm: finish");
    auto fret = device->finish(handle, hidl_vec<KeyParameter>{}, finish_input,
                               hidl_vec<uint8_t>{}, no_auth, no_verify,
                               [&](ErrorCode e, const hidl_vec<KeyParameter>&,
                                   const hidl_vec<uint8_t>& out) {
                                   fec = e;
                                   plain->insert(plain->end(), out.begin(), out.end());
                               });
    if (!fret.isOk() || fec != ErrorCode::OK) {
        *error = fret.isOk() ? fec : ErrorCode::UNKNOWN_ERROR;
        return false;
    }
    mark_stage("gcm: done");
    *error = ErrorCode::OK;
    return true;
}

bool upgrade_key(const sp<KMV41::IKeymasterDevice>& device, const std::vector<uint8_t>& key_blob,
                 const std::vector<KMV4::KeyParameter>& params, std::vector<uint8_t>* upgraded,
                 KMV4::ErrorCode* error) {
    KMV4::ErrorCode ec = KMV4::ErrorCode::UNKNOWN_ERROR;
    hidl_vec<KMV4::KeyParameter> hidl_params = vector_data(params);
    auto blob = blob_data(key_blob.data(), key_blob.size());
    auto ret = device->upgradeKey(blob, hidl_params,
                                  [&](KMV4::ErrorCode e, const hidl_vec<uint8_t>& out) {
                                      ec = e;
                                      if (e == KMV4::ErrorCode::OK)
                                          upgraded->assign(out.begin(), out.end());
                                  });
    if (!ret.isOk() || ec != KMV4::ErrorCode::OK) {
        *error = ret.isOk() ? ec : KMV4::ErrorCode::UNKNOWN_ERROR;
        return false;
    }
    *error = KMV4::ErrorCode::OK;
    return true;
}

int fail(KMV4::ErrorCode error, char* err, size_t cap) {
    set_error(err, cap, describe_error(error));
    return static_cast<int>(error) == 0 ? 1 : static_cast<int>(error);
}

}  // namespace

extern "C" {

struct j716f_keymaster_token {
    uint32_t present;
    uint64_t challenge;
    uint64_t user;
    uint64_t authenticator;
    uint32_t kind;
    uint64_t when;
    const uint8_t* mac;
    size_t mac_len;
};

int j716f_keymaster_hidl_probe(char* err, size_t err_cap) {
    try {
        auto device = service();
        if (!device) {
            set_error(err, err_cap, "android.hardware.keymaster@4.1::IKeymasterDevice/default is not running");
            return 1;
        }
        return 0;
    } catch (const std::exception& e) {
        set_error(err, err_cap, e.what());
        return 1;
    } catch (...) {
        set_error(err, err_cap, "unknown error");
        return 1;
    }
}

int j716f_keymaster_hidl_gcm_decrypt(const uint8_t* key_blob, size_t key_len,
                                     const uint8_t* app_id, size_t app_id_len,
                                     const uint8_t* nonce, size_t nonce_len,
                                     const uint8_t* body, size_t body_len,
                                     const struct j716f_keymaster_token* token,
                                     uint8_t** out, size_t* out_len,
                                     char* err, size_t err_cap) {
    if (!out || !out_len) {
        set_error(err, err_cap, "missing output");
        return 1;
    }
    *out = nullptr;
    *out_len = 0;
    try {
        auto device = service();
        if (!device) {
            set_error(err, err_cap, "android.hardware.keymaster@4.1::IKeymasterDevice/default is not running");
            return 1;
        }
        PrefixResult key = remove_prefix(key_blob, key_len);
        if (key.software) {
            set_error(err, err_cap, "the key is a software KeyMint blob, not a Keymaster 4.1 blob");
            return 1;
        }
        std::vector<KMV4::KeyParameter> params;
        make_gcm_params(app_id, app_id_len, nonce, nonce_len, &params);
        KMV4::HardwareAuthToken auth{};
        if (token && token->present) {
            auth = auth_token(token->present, token->challenge, token->user, token->authenticator,
                              token->kind, token->when, token->mac, token->mac_len);
        }
        std::vector<uint8_t> plain;
        KMV4::ErrorCode ec = KMV4::ErrorCode::UNKNOWN_ERROR;
        if (!decrypt_gcm(device, key.blob, params, auth, body, body_len, &plain, &ec)) {
            if (ec == KMV4::ErrorCode::KEY_REQUIRES_UPGRADE) {
                mark_stage("gcm: upgrade");
                std::vector<uint8_t> upgraded;
                KMV4::ErrorCode uec = KMV4::ErrorCode::UNKNOWN_ERROR;
                if (!upgrade_key(device, key.blob, params, &upgraded, &uec))
                    return fail(uec, err, err_cap);
                mark_stage("gcm: retry");
                if (!decrypt_gcm(device, upgraded, params, auth, body, body_len, &plain, &ec))
                    return fail(ec, err, err_cap);
            } else {
                return fail(ec, err, err_cap);
            }
        }
        *out = static_cast<uint8_t*>(std::malloc(plain.size()));
        if (!*out && !plain.empty()) {
            set_error(err, err_cap, "out of memory");
            return 1;
        }
        if (!plain.empty()) std::memcpy(*out, plain.data(), plain.size());
        *out_len = plain.size();
        return 0;
    } catch (const std::exception& e) {
        set_error(err, err_cap, e.what());
        return 1;
    } catch (...) {
        set_error(err, err_cap, "unknown error");
        return 1;
    }
}

int j716f_keymaster_hidl_ephemeral(const uint8_t* key_blob, size_t key_len,
                                   uint8_t** out, size_t* out_len,
                                   char* err, size_t err_cap) {
    if (!out || !out_len) {
        set_error(err, err_cap, "missing output");
        return 1;
    }
    *out = nullptr;
    *out_len = 0;
    try {
        auto device = service();
        if (!device) {
            set_error(err, err_cap, "android.hardware.keymaster@4.1::IKeymasterDevice/default is not running");
            return 1;
        }
        PrefixResult key = remove_prefix(key_blob, key_len);
        if (key.software) {
            set_error(err, err_cap, "the key is a software KeyMint blob, not a Keymaster 4.1 blob");
            return 1;
        }
        std::vector<uint8_t> exported;
        KMV4::ErrorCode export_error = KMV4::ErrorCode::UNKNOWN_ERROR;
        mark_stage("ephemeral: export");
        auto export_once = [&](const std::vector<uint8_t>& blob) -> bool {
            auto ret = device->exportKey(KMV4::KeyFormat::RAW, blob_data(blob.data(), blob.size()),
                                         hidl_vec<uint8_t>{}, hidl_vec<uint8_t>{},
                                         [&](KMV4::ErrorCode e, const hidl_vec<uint8_t>& value) {
                                             export_error = e;
                                             if (e == KMV4::ErrorCode::OK)
                                                 exported.assign(value.begin(), value.end());
                                             else
                                                 exported.clear();
                                         });
            return ret.isOk();
        };
        if (!export_once(key.blob)) {
            set_error(err, err_cap, "exportKey transaction failed");
            return 1;
        }
        if (export_error == KMV4::ErrorCode::KEY_REQUIRES_UPGRADE) {
            mark_stage("ephemeral: upgrade");
            std::vector<uint8_t> upgraded;
            KMV4::ErrorCode uec = KMV4::ErrorCode::UNKNOWN_ERROR;
            if (!upgrade_key(device, key.blob, {}, &upgraded, &uec))
                return fail(uec, err, err_cap);
            mark_stage("ephemeral: retry");
            if (!export_once(upgraded)) {
                set_error(err, err_cap, "exportKey transaction failed for the upgraded key");
                return 1;
            }
        }
        if (export_error != KMV4::ErrorCode::OK) {
            return fail(export_error, err, err_cap);
        }
        mark_stage("ephemeral: done");
        *out = static_cast<uint8_t*>(std::malloc(exported.size()));
        if (!*out && !exported.empty()) {
            set_error(err, err_cap, "out of memory");
            return 1;
        }
        if (!exported.empty()) std::memcpy(*out, exported.data(), exported.size());
        *out_len = exported.size();
        return 0;
    } catch (const std::exception& e) {
        set_error(err, err_cap, e.what());
        return 1;
    } catch (...) {
        set_error(err, err_cap, "unknown error");
        return 1;
    }
}

int j716f_keymaster_hidl_usable(const uint8_t* key_blob, size_t key_len,
                                const uint8_t* app_id, size_t app_id_len,
                                char* err, size_t err_cap) {
    try {
        auto device = service();
        if (!device) {
            set_error(err, err_cap, "android.hardware.keymaster@4.1::IKeymasterDevice/default is not running");
            return 1;
        }
        PrefixResult key = remove_prefix(key_blob, key_len);
        if (key.software) {
            set_error(err, err_cap, "the key is a software KeyMint blob, not a Keymaster 4.1 blob");
            return 1;
        }
        std::vector<KMV4::KeyParameter> params;
        const uint8_t zero_nonce[12] = {};
        make_gcm_params(app_id, app_id_len, zero_nonce, sizeof(zero_nonce), &params);
        KMV4::HardwareAuthToken auth{};
        uint64_t handle = 0;
        KMV4::ErrorCode ec = KMV4::ErrorCode::UNKNOWN_ERROR;
        mark_stage("usable: begin");
        auto ret = device->begin(KMV4::KeyPurpose::DECRYPT,
                                 blob_data(key.blob.data(), key.blob.size()),
                                 vector_data(params), auth,
                                 [&](KMV4::ErrorCode e, const hidl_vec<KMV4::KeyParameter>&, uint64_t h) {
                                     ec = e;
                                     handle = h;
                                 });
        if (!ret.isOk() || ec != KMV4::ErrorCode::OK) {
            set_error(err, err_cap, describe_error(ret.isOk() ? ec : KMV4::ErrorCode::UNKNOWN_ERROR));
            return 1;
        }
        mark_stage("usable: abort");
        device->abort(handle);
        mark_stage("usable: done");
        return 0;
    } catch (const std::exception& e) {
        set_error(err, err_cap, e.what());
        return 1;
    } catch (...) {
        set_error(err, err_cap, "unknown error");
        return 1;
    }
}

void j716f_keymaster_hidl_free(void* ptr) {
    std::free(ptr);
}

}  // extern "C"
