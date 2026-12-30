#include "operations.hpp"
#include "../beacon.hpp"
#include "../seal.hpp"
#include <openssl/sha.h>
#include <algorithm>
#include <boost/endian/conversion.hpp>

namespace n42::cl {
using boost::endian::load_little_u64;

// BeaconState field positions shared by Fulu and Gloas.
enum { slot = 2, latest_header = 4, validators = 11, pending_deposits = 34, proposer_lookahead = 37 };

bool process_deposit_request(const Schema& types, Value& state, Value request) {
    auto& pending = state.children[pending_deposits].children;
    if (pending.size() >= types.at("PendingDeposits").limit) return false;
    if (state.children.size() == proposer_lookahead && load_little_u64(state.children[28].bytes.data()) == UINT64_MAX)
        state.children[28] = request.children.back();
    request.children.back() = state.children[slot]; // Replace request index with deposit slot.
    pending.push_back(std::move(request));
    return true;
}

bool process_block_header(const Schema& types, Value& state, const Value& block) {
    auto& s = state.children;
    auto& b = block.children;
    auto& header = s[latest_header];
    auto current = load_little_u64(s[slot].bytes.data());
    auto proposer = load_little_u64(b[1].bytes.data());
    if (b[0].bytes != s[slot].bytes || current <= load_little_u64(header.children[0].bytes.data()) ||
        proposer != proposer_index(types, state) ||
        proposer >= s[validators].children.size() || s[validators].children[proposer].children[3].bytes[0] ||
        !std::ranges::equal(b[2].bytes, root(types.at("BeaconBlockHeader"), header))) return false;
    auto body = root(types.at("BeaconBlockBody"), b[4]);
    header.children = {b[0], b[1], b[2], Value{Data(32), {}}, Value{Data(body.begin(), body.end()), {}}};
    return true;
}

bool process_address_change(const Schema& types, Value& state, const Value& change,
                            std::array<unsigned char, 4> genesis_version) {
    auto& message = change.children[0];
    auto& fields = message.children;
    auto index = load_little_u64(fields[0].bytes.data());
    auto& registry = state.children[validators].children;
    if (index >= registry.size()) return false;
    auto& credentials = registry[index].children[1].bytes;
    auto& key = fields[1].bytes;
    Hash digest, genesis;
    if (!SHA256(key.data(), key.size(), digest.data())) throw std::runtime_error("SHA256 unavailable");
    digest[0] = 0;
    if (!std::ranges::equal(credentials, digest)) return false;

    std::ranges::copy(state.children[1].bytes, genesis.begin());
    auto domain = proposer_domain(genesis_version, genesis);
    domain[0] = 0x0a; // DOMAIN_BLS_TO_EXECUTION_CHANGE
    auto object = root(types.at("BLSToExecutionChange"), message);
    Value signing{{}, {{Data(object.begin(), object.end()), {}}, {Data(domain.begin(), domain.end()), {}}}};
    if (!verify_bls_signature(key, root(types.at("SigningData"), signing), change.children[1].bytes)) return false;
    credentials.assign(12, 0);
    credentials[0] = 1;
    append(credentials, fields[2].bytes);
    return true;
}
}
