#pragma once
#include "codec.hpp"
#include <mutex>

namespace n42 {
inline constexpr size_t falcon_key = 897, falcon_signature = 666;

// A collision only evicts a successful check. Never hold the lock during verification.
class FalconChecks {
    std::mutex mutex;
    std::array<std::optional<codec::Hash>, 16384> entries{};
    auto& slot(const codec::Hash& id) { return entries[(id[0] * 256 + id[1]) % entries.size()]; }

public:
    bool contains(const codec::Hash& id) {
        std::lock_guard lock(mutex);
        return slot(id) == id;
    }
    void remember(const codec::Hash& id) {
        std::lock_guard lock(mutex);
        slot(id) = id;
    }
};

// Checks a padded Falcon-512 signature. Malformed keys and signatures get the verdict of PQClean's falcon-padded-512.
bool verify_falcon(codec::Bytes key, codec::Bytes signature, codec::Bytes message);
}
