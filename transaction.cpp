#include "transaction.hpp"
#include "eight_keys.h"
#include "falcon.hpp"
#include "parallel.hpp"
#include <algorithm>
#include <secp256k1_recovery.h>

namespace n42 {
using namespace codec;

static Address address_of(Bytes key) {
    const auto hash = keccak(key);
    Address address;
    std::copy_n(hash.end() - address.size(), address.size(), address.begin());
    return address;
}

static std::optional<Address> recover(const Hash& signing_hash, uint8_t parity, Fee r, Fee s, bool high = false) {
    if (parity > 1 || !r || !s) return {};
    std::array<unsigned char, 64> compact{};
    export_bits(r, compact.begin() + 31 - boost::multiprecision::msb(r) / 8, 8);
    export_bits(s, compact.begin() + 63 - boost::multiprecision::msb(s) / 8, 8);
    const auto* ctx = secp256k1_context_static;
    secp256k1_ecdsa_recoverable_signature sig;
    secp256k1_ecdsa_signature standard;
    secp256k1_pubkey key;
    if (!secp256k1_ecdsa_recoverable_signature_parse_compact(ctx, &sig, compact.data(), parity) ||
        !secp256k1_ecdsa_recoverable_signature_convert(ctx, &standard, &sig) ||
        (secp256k1_ecdsa_signature_normalize(ctx, nullptr, &standard) && !high) ||
        !secp256k1_ecdsa_recover(ctx, &key, &sig, signing_hash.data())) return {};
    std::array<unsigned char, 65> bytes;
    size_t size = bytes.size();
    if (!secp256k1_ec_pubkey_serialize(ctx, bytes.data(), &size, &key, SECP256K1_EC_UNCOMPRESSED)) return {};
    return address_of(Bytes(bytes).subspan(1));
}

std::optional<Address> recover_sender(const Transaction& tx, const TransactionRules& rules) {
    if (tx.type == 5) {
        if (tx.falcon.size() != falcon_key + falcon_signature) return {};
        const auto key = Bytes(tx.falcon).first(falcon_key);
        static FalconChecks checked;
        std::array<unsigned char, falcon_key + falcon_signature + 32> input;
        std::copy(tx.signing_hash.begin(), tx.signing_hash.end(), std::copy(tx.falcon.begin(), tx.falcon.end(), input.begin()));
        const auto id = keccak(input);
        if (!checked.contains(id)) {
            if (!verify_falcon(key, Bytes(tx.falcon).subspan(falcon_key), tx.signing_hash)) return {};
            checked.remember(id);
        }
        return address_of(key);
    }
    return recover(tx.signing_hash, tx.parity, tx.r, tx.s, !rules.low_s);
}

std::vector<std::optional<Address>> recover_senders(std::span<const Transaction> all) {
    using Multiples = uint64_t[n42_multiples][8];
    static const auto* multiples = [] {
        auto* out = new Multiples[1];
        n42_generator_multiples(*out);
        return out;
    }();
    static const Fee half{"0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0"};
    std::vector<std::optional<Address>> result(all.size());
    std::array<n42_signature, 8> lanes;
    std::array<size_t, 8> places;
    unsigned count = 0;
    auto run = [&] {
        const auto done = n42_recover_keys(*multiples, lanes.data(), count);
        for (unsigned i = 0; i < count; ++i)
            result[places[i]] = done >> i & 1 ? address_of(lanes[i].key) : recover_sender(all[places[i]]);
        count = 0;
    };
    for (size_t i = 0; i < all.size(); ++i) {
        const auto& tx = all[i];
        if (tx.type == 5 || tx.parity > 1 || !tx.r || !tx.s || tx.s > half) {
            result[i] = recover_sender(tx);
            continue;
        }
        auto& lane = lanes[count] = {};
        std::ranges::copy(tx.signing_hash, lane.hash);
        export_bits(tx.r, lane.r + 31 - boost::multiprecision::msb(tx.r) / 8, 8);
        export_bits(tx.s, lane.s + 31 - boost::multiprecision::msb(tx.s) / 8, 8);
        lane.parity = tx.parity;
        places[count++] = i;
        if (count == lanes.size()) run();
    }
    if (count) run();
    return result;
}

std::optional<Address> recover_authority(const Authorization& a) {
    Data chain;
    if (a.chain) export_bits(a.chain, std::back_inserter(chain), 8);
    auto fields = rlp(chain);
    append(fields, rlp(a.address));
    append(fields, rlp(a.nonce));
    Data message{0x05};
    append(message, list(fields));
    return recover(keccak(message), a.parity, a.r, a.s);
}

template<class T>
static bool integer(Bytes& input, T& value, size_t width = std::numeric_limits<T>::digits / 8) {
    auto bytes = take(input);
    if (!bytes || bytes->size() > width || (!bytes->empty() && !bytes->front())) return false;
    value = 0;
    for (auto b : *bytes) value = (value << 8) | b;
    return true;
}

template<size_t N>
static bool fixed(Bytes& input, std::array<unsigned char, N>& value) {
    auto bytes = take(input);
    if (!bytes || bytes->size() != N) return false;
    std::ranges::copy(*bytes, value.begin());
    return true;
}

static bool access_list(Bytes& input, Transaction& tx) {
    auto entries = take(input, true);
    if (!entries) return false;
    while (!entries->empty()) {
        auto entry = take(*entries, true);
        auto& [address, slots] = tx.access.emplace_back();
        if (!entry || !fixed(*entry, address)) return false;
        auto keys = take(*entry, true);
        if (!keys || !entry->empty()) return false;
        while (!keys->empty())
            if (!fixed(*keys, slots.emplace_back())) return false;
    }
    return true;
}

static bool blob_hashes(Bytes& input, Transaction& tx) {
    auto entries = take(input, true);
    if (!entries) return false;
    while (!entries->empty())
        if (!fixed(*entries, tx.blobs.emplace_back())) return false;
    return true;
}

static bool authorizations(Bytes& input, Transaction& tx) {
    auto entries = take(input, true);
    if (!entries) return false;
    while (!entries->empty()) {
        auto e = take(*entries, true);
        auto& a = tx.authorizations.emplace_back();
        if (!e || !integer(*e, a.chain) || !fixed(*e, a.address) || !integer(*e, a.nonce) ||
            !integer(*e, a.parity) || !integer(*e, a.r) || !integer(*e, a.s) || !e->empty()) return false;
    }
    return true;
}

std::optional<Transaction> decode_transaction(Bytes raw, uint64_t chain, uint64_t block_limit, bool blobs, std::string_view* reason, const TransactionRules& rules,
                                              bool without_signature) {
    auto refuse = [&](std::string_view name) -> std::optional<Transaction> {
        if (reason) *reason = name;
        return {};
    };
    if (raw.empty()) return {};
    Transaction tx{};
    if (raw.front() < 0xc0) {
        tx.type = raw.front();
        if (tx.type != 1 && tx.type != 2 && tx.type != 4 && !(blobs && tx.type == 3) && !(tx.type == 5 && rules.newest >= 5)) return {};
        raw = raw.subspan(1);
    }
    if (tx.type > rules.newest) {
        constexpr std::string_view names[] = {"TransactionException.TYPE_1_TX_PRE_FORK", "TransactionException.TYPE_2_TX_PRE_FORK",
                                              "TransactionException.TYPE_3_TX_PRE_FORK", "TransactionException.TYPE_4_TX_PRE_FORK"};
        return refuse(names[tx.type - 1]);
    }
    auto fields = take(raw, true);
    if (!fields || !raw.empty()) return {};
    Bytes f = *fields;
    tx.chain = chain;
    if (tx.type && !integer(f, *tx.chain)) return {};
    if (*tx.chain != chain) return refuse("TransactionException.INVALID_CHAINID");
    if (!integer(f, tx.nonce)) return {};
    if (tx.nonce == UINT64_MAX) return refuse("TransactionException.NONCE_IS_MAX");
    if (!integer(f, tx.tip, 16)) return refuse("TransactionException.GASLIMIT_PRICE_PRODUCT_OVERFLOW");
    if (tx.type < 2) tx.fee = tx.tip;
    else if (!integer(f, tx.fee, 16)) return refuse("TransactionException.GASLIMIT_PRICE_PRODUCT_OVERFLOW");
    else if (tx.fee < tx.tip) return refuse("TransactionException.PRIORITY_GREATER_THAN_MAX_FEE_PER_GAS");
    if (!integer(f, tx.gas, rules.limits ? 4 : 8)) return refuse("TransactionException.GAS_LIMIT_EXCEEDS_MAXIMUM");
    if (tx.gas > block_limit) return refuse("TransactionException.GAS_ALLOWANCE_EXCEEDED");

    auto to = take(f);
    if (!to || (!to->empty() && to->size() != 20)) return {};
    if (!to->empty()) std::ranges::copy(*to, tx.to.emplace().begin());
    if (!integer(f, tx.value)) return {};
    auto data = take(f);
    if (!data) return {};
    if (rules.limits && !tx.to && data->size() > 131072) return refuse("TransactionException.INITCODE_SIZE_EXCEEDED");
    if (tx.type && !access_list(f, tx)) return {};
    if (tx.type == 3) {
        if (!tx.to) return refuse("TransactionException.TYPE_3_TX_CONTRACT_CREATION");
        if (!integer(f, tx.blob_fee) || !blob_hashes(f, tx)) return {};
        if (tx.blobs.empty()) return refuse("TransactionException.TYPE_3_TX_ZERO_BLOBS");
    }
    if (tx.type == 4) {
        if (!tx.to) return refuse("TransactionException.TYPE_4_TX_CONTRACT_CREATION");
        if (!authorizations(f, tx)) return {};
    }

    if (tx.type == 5) {
        uint8_t algorithm, mode;
        if (!tx.to || !integer(f, algorithm) || !integer(f, mode) || algorithm || mode) return {};
        const auto key = take(f);
        if (!key || key->size() != falcon_key) return {};
        append(tx.falcon, *key);
    }

    const auto unsigned_fields = fields->first(fields->size() - f.size());
    Fee v = 0;
    if (tx.type == 5) {
        const auto signature = take(f);
        if (!signature || signature->size() != falcon_signature || !f.empty()) return {};
        append(tx.falcon, *signature);
    } else if (!integer(f, v) || !integer(f, tx.r) || !integer(f, tx.s) || !f.empty()) return {};
    if (without_signature) {
        tx.data.assign(data->begin(), data->end());
        return tx;
    }
    if (!tx.type) {
        if (v == 27 || v == 28) {
            tx.chain.reset();
            v -= 27;
        } else {
            const Fee base = Fee(chain) * 2 + 35;
            if (v >= 35 && (v < base || v > base + 1)) return refuse("TransactionException.INVALID_CHAINID");
            if (v < base || !rules.chain) return refuse("TransactionException.INVALID_SIGNATURE_VRS");
            v -= base;
        }
    }
    if (tx.type != 5 && (v > 1 || !tx.r || !tx.s)) return refuse("TransactionException.INVALID_SIGNATURE_VRS");
    if (tx.type == 4 && tx.authorizations.empty()) return refuse("TransactionException.TYPE_4_EMPTY_AUTHORIZATION_LIST");
    tx.parity = static_cast<uint8_t>(v);
    // Preserve the canonical field bytes, replacing v,r,s with the EIP-155 suffix only for protected legacy.
    Data message;
    if (tx.type) {
        message.push_back(tx.type);
        append(message, list(unsigned_fields));
    } else if (tx.chain) {
        Data payload(unsigned_fields.begin(), unsigned_fields.end());
        append(payload, rlp(chain));
        payload.insert(payload.end(), 2, 0x80);
        message = list(payload);
    } else message = list(unsigned_fields);
    tx.signing_hash = keccak(message);
    tx.data.assign(data->begin(), data->end());
    return tx;
}

std::vector<std::optional<Signed>> recover_all(std::span<const Data> raw, uint64_t chain, uint64_t block_limit,
                                               unsigned threads, const TransactionRules& rules) {
    std::vector<std::optional<Signed>> result(raw.size());
    in_parallel(raw.size(), 64, threads, [&](size_t from, size_t to) {
        for (size_t i = from; i < to; ++i) {
            auto tx = decode_transaction(raw[i], chain, block_limit, false, nullptr, rules);
            auto sender = tx ? recover_sender(*tx, rules) : std::nullopt;
            if (sender) result[i].emplace(std::move(*tx), *sender);
        }
    });
    return result;
}
}
