#include "inclusion.hpp"
#include "gas.hpp"

namespace n42 {
bool SenderState::reserve(const Transaction& tx) {
    const Fee gas = tx.fee * tx.gas; // Decoded caps are u128 and gas is u32.
    if (has_code || nonce != tx.nonce || balance < tx.value || balance - tx.value < gas) return false;
    balance -= tx.value + gas;
    ++nonce;
    return true;
}

bool InclusionState::reserve(const Transaction& tx, const Address& sender, SenderState parent) {
    if (authorities.contains(sender)) return false;
    if (auto it = senders.find(sender); it != senders.end()) parent = it->second;
    if (!parent.reserve(tx)) return false;

    std::vector<Address> signers;
    for (const auto& auth : tx.authorizations) {
        auto signer = recover_authority(auth);
        if (!signer) continue;
        if (*signer == sender || senders.contains(*signer)) return false;
        signers.push_back(*signer);
    }
    authorities.insert(signers.begin(), signers.end());
    senders.insert_or_assign(sender, parent);
    return true;
}

bool check_inclusion(std::span<const codec::Data> raw,
                     const std::map<Address, SenderState>& parent, uint64_t chain,
                     Fee base_fee, uint64_t gas_limit) {
    InclusionState selected;
    uint64_t remaining = gas_limit;
    for (const auto& bytes : raw) {
        const auto tx = decode_transaction(bytes, chain, gas_limit);
        if (!tx || !tx->chain || tx->gas > remaining) return false;
        remaining -= tx->gas;
        auto sender = recover_sender(*tx);
        if (!sender || !check_gas(*tx, *sender, base_fee)) return false;
        auto it = parent.find(*sender);
        if (!selected.reserve(*tx, *sender, it == parent.end() ? SenderState{} : it->second)) return false;
    }
    return true;
}
}
