#pragma once
#include "codec.hpp"

namespace n42 {
inline constexpr size_t falcon_key = 897, falcon_signature = 666;

// Checks a padded Falcon-512 signature. Malformed keys and signatures get the verdict of PQClean's falcon-padded-512.
bool verify_falcon(codec::Bytes key, codec::Bytes signature, codec::Bytes message);
}
