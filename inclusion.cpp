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

bool check_inclusion(std::span<const codec::Data> raw,
                     const std::map<Address, SenderState>& parent, uint64_t chain,
                     Fee base_fee, uint64_t gas_limit) {
    std::map<Address, SenderState> senders;
    std::vector<Address> authorities;
    uint64_t remaining = gas_limit;
    for (const auto& bytes : raw) {
        const auto tx = decode_transaction(bytes, chain, gas_limit);
        if (!tx || !tx->chain || tx->gas > remaining) return false;
        remaining -= tx->gas;
        auto sender = recover_sender(*tx);
        if (!sender || !check_gas(*tx, *sender, base_fee)) return false;
        for (auto& auth : tx->authorizations)
            if (auto signer = recover_authority(auth)) authorities.push_back(*signer);

        // Reserve the full fee cap. Incoming transfers cannot fund later transactions.
        auto [it, fresh] = senders.try_emplace(*sender);
        auto& account = it->second;
        if (fresh) {
            if (auto p = parent.find(*sender); p != parent.end()) account = p->second;
        }
        if (!account.reserve(*tx)) return false;
    }
    for (const auto& authority : authorities)
        if (senders.contains(authority)) return false;
    return true;
}
}
