#include "transfer.hpp"
#include "gas.hpp"
#include "parallel.hpp"
#include <unordered_map>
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

bool execute_transfers(Accounts& accounts, TransferGas& gas, const Header& h, std::span<const Signed> txs,
                       std::span<Account* const> places, unsigned threads, std::vector<Receipt>& receipts, bool osaka) {
    constexpr uint64_t paid = 21'000;
    if (txs.empty() || places.size() != 2 * txs.size() || txs.size() > h.limit / paid) return false;
    struct Shard {
        std::unordered_map<Account*, Account> payers;
        Fee tips{};
        bool valid{};
    };
    std::array<Shard, 256> shards;
    std::atomic<bool> plain = true;
    in_parallel(txs.size(), 1024, threads, [&](size_t begin, size_t end) {
        for (size_t i = begin; i < end; ++i) {
            const auto& [tx, from] = txs[i];
            if (tx.type > 2 || tx.gas != paid || !tx.to || !tx.value || from == h.maker ||
                !places[2 * i] || !places[2 * i + 1]) plain = false;
        }
    });
    if (!plain) return false;
    ByteGroups sends(txs.size(), threads, [&](size_t i) { return txs[i].sender.front(); });
    ByteGroups receives(txs.size(), threads, [&](size_t i) { return txs[i].tx.to->front(); });
    receipts.resize(txs.size());
    in_parallel(shards.size(), 1, threads, [&](size_t at, size_t) {
        auto& shard = shards[at];
        Accounts fees;
        Account sink;
        sink.balance = 1; // All actual recipients must already exist.
        for (const size_t i : sends[at]) {
            auto* source = places[2 * i];
            auto [it, inserted] = shard.payers.try_emplace(source);
            if (inserted) {
                if (!source->code.empty()) return;
                it->second.nonce = source->nonce;
                it->second.balance = source->balance;
            }
            TransferGas one;
            auto receipt = execute_transfer(fees, one, h, txs[i], &it->second, &sink, osaka);
            if (!receipt || !receipt->success || one.paid != paid || one.regular != paid || one.state) return;
            receipt->cumulative_gas = (i + 1) * paid;
            receipts[i] = std::move(*receipt);
        }
        for (const size_t i : receives[at]) {
            auto* target = places[2 * i + 1];
            if (target->empty() || !target->code.empty() || shard.payers.contains(target)) return;
        }
        if (const auto* maker = fees.peek(h.maker)) shard.tips = maker->balance;
        shard.valid = true;
    });
    if (!std::ranges::all_of(shards, &Shard::valid)) {
        receipts.clear();
        return false;
    }
    // No recipient funds a payer. Each account is written by just one shard.
    in_parallel(shards.size(), 1, threads, [&](size_t at, size_t) {
        for (const auto& [source, after] : shards[at].payers) {
            source->nonce = after.nonce;
            source->balance = after.balance;
        }
        for (const size_t i : receives[at]) credit(*places[2 * i + 1], txs[i].tx.value);
    });
    for (const auto& shard : shards) if (shard.tips) credit(accounts[h.maker], shard.tips);
    gas = {txs.size() * paid, txs.size() * paid, 0};
    return true;
}
}
