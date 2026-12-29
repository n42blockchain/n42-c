#include "transfer.hpp"
#include "gas.hpp"
#include <algorithm>

namespace n42 {
bool precompile(const Address& to) {
    if (std::any_of(to.begin(), to.end() - 2, [](auto b) { return b != 0; })) return false;
    const auto n = to[18] * 256 + to[19];
    return (1 <= n && n <= 0x11) || n == 0x100;
}

Log transfer_log(const Address& from, const Address& to, const Fee& value) {
    static constexpr unsigned char event[] = "Transfer(address,address,uint256)";
    static const auto topic = codec::keccak(codec::Bytes(event, sizeof(event) - 1));
    Log log{{}, {topic, {}, {}}, codec::Data(32)};
    log.address.fill(0xff);
    log.address.back() = 0xfe;
    std::ranges::copy(from, log.topics[1].begin() + 12);
    std::ranges::copy(to, log.topics[2].begin() + 12);
    export_bits(value, log.data.begin() + 31 - boost::multiprecision::msb(value) / 8, 8);
    return log;
}

void credit(Account& account, Fee amount) {
    const auto max = std::numeric_limits<Fee>::max();
    account.balance += std::min(amount, Fee(max - account.balance));
}

std::optional<Receipt> execute_transfer(Accounts& accounts, TransferGas& gas, const Header& h,
                                        uint64_t chain, codec::Bytes raw, bool osaka) {
    auto tx = decode_transaction(raw, chain, h.limit);
    if (!tx || tx->type == 4 || !tx->to || precompile(*tx->to)) return {};
    const auto& to = *tx->to;
    auto target = accounts.find(to);
    if (target != accounts.end() && !target->second.code.empty()) return {};
    auto from = recover_sender(*tx);
    if (!from) return {};
    return execute_transfer(accounts, gas, h, {std::move(*tx), *from}, nullptr, nullptr, osaka);
}

std::optional<Receipt> execute_transfer(Accounts& accounts, TransferGas& gas, const Header& h, const Signed& known,
                                        Account* source, Account* target, bool osaka) {
    const auto* tx = &known.tx;
    const auto* from = &known.sender;
    if (tx->type == 4 || !tx->to || precompile(*tx->to)) return {};
    const auto& to = *tx->to;
    // A new entry moves no other one.
    auto place = [&](Account*& known, const Address& address) {
        if (known) return;
        if (const auto it = accounts.find(address); it != accounts.end()) known = &it->second;
    };
    place(target, to);
    if (target && !target->code.empty()) return {};
    auto cost = check_gas(*tx, *from, h.fee, osaka);
    const auto regular = std::min<uint64_t>(tx->gas, 1 << 24);
    if (!cost || gas.regular > h.limit - regular ||
        gas.state > h.limit - tx->gas) return {};
    const Account empty{};
    place(source, *from);
    const auto& payer = source ? *source : empty;
    if (payer.nonce != tx->nonce || !payer.code.empty() || payer.balance < tx->value ||
        payer.balance - tx->value < tx->gas * tx->fee) return {};

    // EIP-8037 charges new accounts separately. Exhaustion returns the unused reservoir.
    const bool move = tx->value && to != *from;
    const bool fresh = move && (!target || target->empty());
    const uint64_t state = fresh && !osaka ? 120 * 1530 : 0;
    const bool success = cost->intrinsic + state <= tx->gas;
    const auto paid = success ? std::max(cost->floor, cost->intrinsic + state) : regular;
    if (gas.paid > UINT64_MAX - paid) return {};
    gas.paid += paid;
    gas.regular += success ? std::max(cost->floor, cost->intrinsic) : regular;
    gas.state += success ? state : 0;
    auto& sender = source ? *source : accounts[*from];
    ++sender.nonce;
    sender.balance -= cost->price * paid;
    Receipt receipt{success, gas.paid, {}};
    if (success && move) {
        sender.balance -= tx->value;
        credit(target ? *target : accounts[to], tx->value);
        if (!osaka) receipt.logs.push_back(transfer_log(*from, to, tx->value));
    }
    if (cost->tip) credit(accounts[h.maker], cost->tip * paid);
    return receipt;
}
}
