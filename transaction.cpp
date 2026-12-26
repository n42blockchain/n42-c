#include "transaction.hpp"
#include <algorithm>
#include <atomic>
#include <future>
#include <secp256k1_recovery.h>

namespace n42 {
using namespace codec;

static std::optional<Address> recover(const Hash& signing_hash, uint8_t parity, Fee r, Fee s) {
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
        secp256k1_ecdsa_signature_normalize(ctx, nullptr, &standard) ||
        !secp256k1_ecdsa_recover(ctx, &key, &sig, signing_hash.data())) return {};
    std::array<unsigned char, 65> bytes;
    size_t size = bytes.size();
    if (!secp256k1_ec_pubkey_serialize(ctx, bytes.data(), &size, &key, SECP256K1_EC_UNCOMPRESSED)) return {};
    auto hash = keccak(Bytes(bytes).subspan(1));
    Address sender;
    std::copy_n(hash.end() - sender.size(), sender.size(), sender.begin());
    return sender;
}

std::optional<Address> recover_sender(const Transaction& tx) {
    return recover(tx.signing_hash, tx.parity, tx.r, tx.s);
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

static bool authorizations(Bytes& input, Transaction& tx) {
    auto entries = take(input, true);
    if (!entries || entries->empty()) return false;
    while (!entries->empty()) {
        auto e = take(*entries, true);
        auto& a = tx.authorizations.emplace_back();
        if (!e || !integer(*e, a.chain) || !fixed(*e, a.address) || !integer(*e, a.nonce) ||
            !integer(*e, a.parity) || !integer(*e, a.r) || !integer(*e, a.s) || !e->empty()) return false;
    }
    return true;
}

std::optional<Transaction> decode_transaction(Bytes raw, uint64_t chain, uint64_t block_limit) {
    if (raw.empty()) return {};
    Transaction tx{};
    if (raw.front() < 0xc0) {
        tx.type = raw.front();
        if (tx.type != 1 && tx.type != 2 && tx.type != 4) return {};
        raw = raw.subspan(1);
    }
    auto fields = take(raw, true);
    if (!fields || !raw.empty()) return {};
    Bytes f = *fields;
    tx.chain = chain;
    if (tx.type && (!integer(f, *tx.chain) || *tx.chain != chain)) return {};
    if (!integer(f, tx.nonce) || tx.nonce == UINT64_MAX || !integer(f, tx.tip, 16)) return {};
    if (tx.type < 2) tx.fee = tx.tip;
    else if (!integer(f, tx.fee, 16) || tx.fee < tx.tip) return {};
    if (!integer(f, tx.gas, 4) || tx.gas > block_limit) return {};

    auto to = take(f);
    if (!to || (!to->empty() && to->size() != 20)) return {};
    if (!to->empty()) std::ranges::copy(*to, tx.to.emplace().begin());
    if (!integer(f, tx.value)) return {};
    auto data = take(f);
    if (!data || (!tx.to && data->size() > 131072)) return {};
    if (tx.type && !access_list(f, tx)) return {};
    if (tx.type == 4 && (!tx.to || !authorizations(f, tx))) return {};

    const auto unsigned_fields = fields->first(fields->size() - f.size());
    Fee v;
    if (!integer(f, v) || !integer(f, tx.r) || !integer(f, tx.s) || !f.empty()) return {};
    if (!tx.type) {
        if (v == 27 || v == 28) {
            tx.chain.reset();
            v -= 27;
        } else {
            const Fee base = Fee(chain) * 2 + 35;
            if (v < base) return {};
            v -= base;
        }
    }
    if (v > 1 || !tx.r || !tx.s) return {};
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
                                               unsigned threads) {
    constexpr size_t step = 64;
    std::vector<std::optional<Signed>> result(raw.size());
    std::atomic<size_t> next{};
    auto work = [&] {
        for (size_t at; (at = next.fetch_add(step)) < raw.size();)
            for (size_t i = at; i < std::min(at + step, raw.size()); ++i) {
                auto tx = decode_transaction(raw[i], chain, block_limit);
                auto sender = tx ? recover_sender(*tx) : std::nullopt;
                if (sender) result[i].emplace(std::move(*tx), *sender);
            }
    };
    std::vector<std::future<void>> others;
    for (size_t i = 1; i < std::min<size_t>(threads, (raw.size() + step - 1) / step); ++i)
        others.push_back(std::async(std::launch::async, work));
    work();
    for (auto& other : others) other.get();
    return result;
}
}
