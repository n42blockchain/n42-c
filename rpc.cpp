#include "call.hpp"
#include "contract.hpp"
#include "falcon.hpp"
#include "gas.hpp"
#include "inclusion.hpp"
#include "system_calls.hpp"
#include "trace.hpp"
#include "vm.hpp"
#include <algorithm>
#include <boost/algorithm/hex.hpp>
#include <boost/json.hpp>
#include <charconv>
#include <random>
#include <ranges>
#include <set>
#include <evmone/constants.hpp>
#include <test/state/host.hpp>
#include <test/state/precompiles.hpp>
#include <test/state/state.hpp>

namespace n42 {
using namespace codec;
namespace json = boost::json;
namespace vmstate = evmone::state;

// The accounts and slots that a call touches, for its access list.
static bool builtin(const std::optional<int>& revision, const Address& to) {
    return revision ? vmstate::is_precompile(static_cast<evmc_revision>(*revision), std::bit_cast<evmc::address>(to)) : precompile(to);
}

struct Touched {
    std::map<Address, std::set<Hash>> all;
    std::set<Address> warm; // Without being named. To name them alone would only cost gas.
    std::optional<int> revision{}; // As in BlockRules.
    void tidy() {
        std::erase_if(all, [&](const auto& one) {
            return one.second.empty() && (warm.contains(one.first) || builtin(revision, one.first));
        });
    }
};

namespace {
using Error = RpcError;
[[noreturn]] void bad(std::string what) { throw Error{-32602, std::move(what)}; }
[[noreturn]] void failed(std::string what) { throw Error{-32000, std::move(what)}; }

json::string hex(Bytes bytes) {
    json::string out = "0x";
    out.reserve(2 + 2 * bytes.size());
    boost::algorithm::hex_lower(bytes.begin(), bytes.end(), std::back_inserter(out));
    return out;
}

json::string number(const Fee& value) {
    if (!value) return "0x0";
    Data bytes;
    export_bits(value, std::back_inserter(bytes), 8);
    auto text = hex(bytes);
    if (text[2] == '0') text.erase(2, 1);
    return text;
}

std::string_view text(const json::value& value) {
    if (!value.is_string()) bad("expected a hex string");
    return value.get_string();
}

Data bytes(const json::value& value) {
    try {
        return unhex(text(value));
    } catch (const std::invalid_argument&) {
        bad("expected 0x-prefixed bytes");
    }
}

template<size_t N>
std::array<unsigned char, N> fixed(const json::value& value) {
    const auto data = bytes(value);
    if (data.size() != N) bad("expected " + std::to_string(N) + " bytes");
    std::array<unsigned char, N> out;
    std::ranges::copy(data, out.begin());
    return out;
}

// Quantities, with leading zeros and odd lengths accepted.
Hash word32(const json::value& value) {
    auto digits = text(value);
    if (!digits.starts_with("0x") || digits.size() == 2 || digits.size() > 66) bad("expected a hex quantity");
    digits.remove_prefix(2);
    return fixed<32>(json::string("0x" + std::string(64 - digits.size(), '0') + std::string(digits)));
}

Fee quantity256(const json::value& value) {
    Fee out;
    const auto word = word32(value);
    import_bits(out, word.begin(), word.end());
    return out;
}

uint64_t quantity64(const json::value& value) {
    const auto out = quantity256(value);
    if (out > UINT64_MAX) bad("quantity too large");
    return static_cast<uint64_t>(out);
}

const json::value& param(const json::array& params, size_t i) {
    if (i >= params.size()) bad("missing parameter");
    return params[i];
}

// Absent and null mean the same.
const json::value* optional(const json::value* value) { return value && !value->is_null() ? value : nullptr; }
const json::value* optional(const json::array& params, size_t i) {
    return optional(i < params.size() ? &params[i] : nullptr);
}
const json::value* optional(const json::object& object, std::string_view name) {
    return optional(object.if_contains(name));
}

const json::object& object(const json::value& value) {
    if (!value.is_object()) bad("expected an object");
    return value.get_object();
}

// Not to be guessed, since anybody with the id of a filter may remove it.
json::string random_id() {
    Hash id;
    std::random_device random;
    for (auto& byte : id) byte = static_cast<unsigned char>(random());
    return hex(id);
}

json::value address_or_null(const std::optional<Address>& address) {
    return address ? json::value(hex(*address)) : json::value();
}

struct Signed {
    Transaction tx;
    Address sender;
    Fee v; // As encoded.
};

Signed read(Bytes raw, uint64_t chain, const Address* unsigned_by = {}) {
    // It was checked before it was stored, with the rules of its block.
    const TransactionRules any{.newest = 5, .low_s = false, .limits = false};
    auto tx = decode_transaction(raw, chain, INT64_MAX, true, nullptr, any, unsigned_by != nullptr);
    const auto sender = !tx ? std::nullopt : unsigned_by ? std::optional(*unsigned_by) : recover_sender(*tx, any);
    if (!sender) failed("stored transaction is unreadable");
    if (unsigned_by) return {std::move(*tx), *sender, 0};
    Fee v = tx->parity;
    if (!tx->type) v += tx->chain ? Fee(chain) * 2 + 35 : Fee(27);
    return {std::move(*tx), *sender, v};
}

json::object transaction_json(Bytes raw, uint64_t chain, const RpcBlock* block, size_t index, const Address* unsigned_by = {}) {
    const auto [tx, sender, v] = read(raw, chain, unsigned_by);
    json::object out{
        {"hash", hex(keccak(raw))}, {"type", number(tx.type)}, {"nonce", number(tx.nonce)},
        {"blockHash", nullptr}, {"blockNumber", nullptr}, {"transactionIndex", nullptr},
        {"from", hex(sender)}, {"to", address_or_null(tx.to)}, {"value", number(tx.value)},
        {"gas", number(tx.gas)}, {"gasPrice", number(tx.fee)}, {"input", hex(tx.data)},
        {"v", number(v)}, {"r", number(tx.r)}, {"s", number(tx.s)}};
    if (block) {
        out["blockHash"] = hex(block->header.hash);
        out["blockNumber"] = number(block->header.number);
        out["transactionIndex"] = number(index);
        if (block->shown) out["blockTimestamp"] = number(block->header.time);
        out["gasPrice"] = number(block->header.fee + std::min(tx.tip, Fee(tx.fee - block->header.fee)));
    }
    if (tx.chain) out["chainId"] = number(*tx.chain);
    if (!tx.type) return out;
    if (tx.type == 5) {
        for (auto name : {"v", "r", "s"}) out.erase(name);
        out["algType"] = "0x0";
        out["pubkeyMode"] = "0x0";
        out["pubkey"] = hex(Bytes(tx.falcon).first(falcon_key));
        out["signature"] = hex(Bytes(tx.falcon).subspan(falcon_key));
    } else out["yParity"] = number(tx.parity);
    auto& access = out["accessList"].emplace_array();
    for (const auto& [address, slots] : tx.access) {
        json::array keys;
        for (const auto& slot : slots) keys.push_back(hex(slot));
        access.push_back({{"address", hex(address)}, {"storageKeys", std::move(keys)}});
    }
    if (tx.type > 1) {
        out["maxFeePerGas"] = number(tx.fee);
        out["maxPriorityFeePerGas"] = number(tx.tip);
    }
    if (tx.type == 3) {
        out["maxFeePerBlobGas"] = number(tx.blob_fee);
        auto& hashes = out["blobVersionedHashes"].emplace_array();
        for (const auto& hash : tx.blobs) hashes.push_back(hex(hash));
    }
    if (tx.type == 4) {
        auto& list = out["authorizationList"].emplace_array();
        for (const auto& a : tx.authorizations)
            list.push_back({{"chainId", number(a.chain)}, {"address", hex(a.address)}, {"nonce", number(a.nonce)},
                            {"yParity", number(a.parity)}, {"r", number(a.r)}, {"s", number(a.s)}});
    }
    return out;
}

}

json::object log_json(const RpcBlock& block, const Hash& tx, size_t index, size_t log_index, const Log& log) {
    json::array topics;
    for (const auto& topic : log.topics) topics.push_back(hex(topic));
    return {{"address", hex(log.address)}, {"topics", std::move(topics)}, {"data", hex(log.data)},
            {"blockNumber", number(block.header.number)}, {"blockHash", hex(block.header.hash)},
            {"blockTimestamp", number(block.header.time)}, {"transactionHash", hex(tx)},
            {"transactionIndex", number(index)}, {"logIndex", number(log_index)}, {"removed", false}};
}

namespace {
Address created(const Address& sender, uint64_t nonce) {
    auto fields = rlp(sender);
    append(fields, rlp(nonce));
    const auto id = keccak(list(fields));
    Address out;
    std::copy_n(id.begin() + 12, 20, out.begin());
    return out;
}

json::object receipt_json(const RpcBlock& block, uint64_t chain, size_t index) {
    const auto& raw = block.transactions[index];
    const auto& receipt = block.receipts[index];
    const auto [tx, sender, v] = read(raw, chain);
    const auto hash = keccak(raw);
    size_t log_index = 0;
    for (size_t i = 0; i < index; ++i) log_index += block.receipts[i].logs.size();
    json::array logs;
    for (const auto& log : receipt.logs) logs.push_back(log_json(block, hash, index, log_index++, log));
    const auto before = index ? block.receipts[index - 1].cumulative_gas : 0;
    json::object out{{"transactionHash", hex(hash)}, {"transactionIndex", number(index)},
            {"blockHash", hex(block.header.hash)}, {"blockNumber", number(block.header.number)},
            {"from", hex(sender)}, {"to", address_or_null(tx.to)},
            {"cumulativeGasUsed", number(receipt.cumulative_gas)}, {"gasUsed", number(receipt.cumulative_gas - before)},
            {"contractAddress", tx.to ? json::value() : json::value(hex(created(sender, tx.nonce)))}, {"logs", std::move(logs)},
            {"logsBloom", hex(logs_bloom({&receipt, 1}))}, {"status", number(receipt.success)},
            {"effectiveGasPrice", number(block.header.fee + std::min(tx.tip, Fee(tx.fee - block.header.fee)))},
            {"type", number(tx.type)}};
    if (!block.roots.empty()) {
        out.erase("status");
        out["root"] = hex(block.roots[index]);
    }
    if (tx.type == 3) {
        out["blobGasUsed"] = number(tx.blobs.size() * (1 << 17));
        out["blobGasPrice"] = number(block.rules.blob_fee);
    }
    return out;
}

// Header fields keep their Profile 1 meaning, so the state root is the one before the block.
json::object header_json(const Header& h) {
    const Hash zero{};
    return {{"number", number(h.number)}, {"hash", hex(h.hash)}, {"parentHash", hex(h.parent)},
            {"nonce", "0x0000000000000000"}, {"mixHash", hex(zero)}, {"sha3Uncles", hex(zero)},
            {"logsBloom", hex(h.bloom)}, {"transactionsRoot", hex(h.tx_root)}, {"stateRoot", hex(h.state_root)},
            {"receiptsRoot", hex(h.receipts_root)}, {"miner", hex(h.maker)}, {"difficulty", "0x0"},
            {"totalDifficulty", "0x0"}, {"extraData", hex(h.extra)}, {"gasLimit", number(h.limit)},
            {"gasUsed", number(h.used)}, {"timestamp", number(h.time)}, {"baseFeePerGas", number(h.fee)},
            {"withdrawalsRoot", hex(h.rewards_root)}, {"blobGasUsed", "0x0"}, {"excessBlobGas", "0x0"},
            {"parentBeaconBlockRoot", hex(h.evidence_root)}, {"requestsHash", hex(h.requests_hash)},
            {"mobileRegistryRoot", hex(h.mobile_registry_root)}, {"slotNumber", number(h.number)}};
}

}

json::object block_json(const RpcBlock& block, uint64_t chain, bool full, const std::vector<Address>* senders) {
    json::array transactions, rewards;
    for (size_t i = 0; i < block.transactions.size(); ++i) {
        const auto& raw = block.transactions[i];
        if (full) transactions.push_back(transaction_json(raw, chain, &block, i, senders ? &(*senders)[i] : nullptr));
        else transactions.push_back(hex(keccak(raw)));
    }
    // Explorers want an index once in the chain and amounts in gwei. A block has at most two rewards.
    for (const auto& reward : block.rewards)
        rewards.push_back({{"index", number(2 * block.header.number + rewards.size())}, {"validatorIndex", "0x0"},
                           {"address", hex(reward.address)}, {"amount", number(reward.wei / 1'000'000'000)}});
    auto out = block.shown ? *block.shown : header_json(block.header);
    out["size"] = number(block.size);
    if (!out.contains("uncles")) out["uncles"] = json::array();
    out["transactions"] = std::move(transactions);
    if (!block.shown) out["withdrawals"] = std::move(rewards);
    return out;
}

namespace {
// evmone calls back with its own context only, so the interface it gets finds these here.
thread_local Touched* touched;
thread_local const evmc_host_interface* real;
thread_local evmc_host_interface watched;

thread_local const Moved* moved_now;
thread_local std::optional<evmc::uint256be> fee_now;

// evmone's transition drops the output, so keep that of the outermost frame, and what the code touches when wanted.
struct OutputVM : evmc_vm {
    evmc::VM inner{create_vm()};
    Data output;
    std::optional<int64_t> gas_left; // Of the outermost frame, without what is only for the state.
    Touched* wanted;
    const CallView* view;
    std::optional<evmc::uint256be> fee{}; // For the opcode, where the call does not pay it.

    OutputVM(Touched* wanted, const CallView* view)
        : evmc_vm{EVMC_ABI_VERSION, "output", "", [](evmc_vm*) {}, run, nullptr}, wanted(wanted), view(view) {}
    void watch(const evmc_host_interface* host) const {
        touched = wanted;
        moved_now = view->moved;
        fee_now = fee;
        real = host;
        watched = *host;
        if (fee) watched.get_tx_context = [](evmc_host_context* context) {
            auto out = real->get_tx_context(context);
            out.block_base_fee = *fee_now;
            return out;
        };
        if (wanted) {
            watched.access_account = [](evmc_host_context* context, const evmc_address* account) {
                touched->all[std::bit_cast<Address>(*account)];
                return real->access_account(context, account);
            };
            watched.access_storage = [](evmc_host_context* context, const evmc_address* account, const evmc_bytes32* key) {
                touched->all[std::bit_cast<Address>(*account)].insert(std::bit_cast<Hash>(*key));
                return real->access_storage(context, account, key);
            };
        }
        watched.call = [](evmc_host_context* context, const evmc_message* message) {
            if (touched && (message->kind == EVMC_CREATE || message->kind == EVMC_CREATE2))
                touched->warm.insert(std::bit_cast<Address>(message->recipient));
            auto sent = *message;
            // evmone runs the code of such an address, not a precompile.
            if (moved_now && moved_now->off.contains(std::bit_cast<Address>(message->code_address))) sent.flags |= EVMC_DELEGATED;
            return real->call(context, &sent);
        };
    }
    static evmc_result run(evmc_vm* vm, const evmc_host_interface* host, evmc_host_context* context,
                           evmc_revision rev, const evmc_message* message, const uint8_t* code, size_t size) {
        auto& self = *static_cast<OutputVM*>(vm);
        const auto* moved = self.view->moved;
        if (self.wanted || moved || self.fee) {
            if (!message->depth) self.watch(host);
            host = &watched;
        }
        auto result = self.execute(host, context, rev, *message, {code, size}, moved);
        if (!message->depth) {
            self.output.assign(result.output_data, result.output_data + result.output_size);
            self.gas_left = result.gas_left + result.state_gas.left;
            // evmone charges for new code afterwards.
            if (message->kind == EVMC_CREATE && result.status_code == EVMC_SUCCESS) {
                const auto bytes = int64_t(result.output_size);
                *self.gas_left -= rev >= EVMC_AMSTERDAM ? 6 * ((bytes + 31) / 32) + bytes * evmone::COST_PER_STATE_BYTE : bytes * 200;
            }
        }
        return result;
    }
    evmc_result execute(const evmc_host_interface* host, evmc_host_context* context, evmc_revision rev, evmc_message message, Bytes code, const Moved* moved) {
        auto* evmone = inner.get_raw_pointer();
        const auto place = std::bit_cast<Address>(message.code_address);
        if (moved && message.kind != EVMC_CREATE && message.kind != EVMC_CREATE2) {
            const bool off = moved->off.contains(place);
            // The view shows a delegation of the address to itself, see there. That cost the access to a warm account.
            if (off && rev >= (message.depth ? EVMC_PRAGUE : EVMC_AMSTERDAM)) message.gas += 100;
            if (const auto from = moved->at.find(place); from != moved->at.end()) {
                message.code_address = std::bit_cast<evmc::address>(from->second);
                return vmstate::call_precompile(rev, message).release_raw();
            }
            if (off) {
                const auto own = self_code(place);
                return evmone->execute(evmone, host, context, rev, &message, own.data(), own.size());
            }
        }
        return evmone->execute(evmone, host, context, rev, &message, code.data(), code.size());
    }
    Data self_code(const Address& place) const {
        const auto it = view->world.find(place);
        return it == view->world.end() ? Data{} : it->second.code.bytes();
    }
};

[[noreturn]] void reverted(const Data& output) {
    const auto reason = revert_reason(output);
    throw Error{3, reason.empty() ? "execution reverted" : "execution reverted: " + reason, hex(output)};
}

// Why the pool calls a transaction invalid.
std::string_view fault(Bytes raw, uint64_t chain, bool osaka) {
    if (const auto tx = decode_transaction(raw, chain, UINT32_MAX, false, nullptr, {.newest = 5})) {
        const auto sender = recover_sender(*tx);
        return !check_gas(*tx, sender.value_or(Address{}), 0, osaka) ? "intrinsic gas too low" : sender ? "invalid transaction" : "invalid signature";
    }
    // Typed transactions begin with the chain id. Others have it in v, after six fields.
    const bool typed = !raw.empty() && raw.front() < 0xc0;
    if (typed) raw = raw.subspan(1);
    auto fields = take(raw, true);
    for (int i = 0; !typed && fields && i < 6; ++i) if (!take(*fields)) fields.reset();
    const auto item = fields ? take(*fields) : std::nullopt;
    if (!item || item->empty() || item->size() > 9) return "invalid transaction";
    Fee named = 0;
    for (auto byte : *item) named = (named << 8) | byte;
    if (!typed) named = named < 35 ? Fee(chain) : (named - 35) / 2;
    return named == chain ? "invalid transaction" : "invalid chain id";
}
}

namespace {
struct Turn {
    StateLock* lock;
    explicit Turn(StateLock* l) : lock(l) { if (lock) lock->lock_query(); }
    ~Turn() { if (lock) lock->unlock(); }
    Turn(const Turn&) = delete;
};
}

// evmone always runs a precompile at its address, but for calls that come there by a delegation. So an address whose
// precompile is off shows a delegation to itself, and one that got a precompile has code. OutputVM knows what to run.
static Data shown_code(const Moved& moved, const Address& address) {
    if (!moved.off.contains(address)) return moved.at.contains(address) ? Data{0xfe} : Data{};
    Data out{0xef, 1, 0};
    append(out, address);
    return out;
}

std::optional<CallView::Account> CallView::get_account(const evmc::address& address) const noexcept {
    auto out = WorldView::get_account(address);
    const auto name = std::bit_cast<Address>(address);
    if (out && caller == name) out->code_hash = std::bit_cast<evmc::bytes32>(Code().hash());
    if (const auto code = moved ? shown_code(*moved, name) : Data{}; !code.empty()) {
        if (!out) out.emplace().code_hash = std::bit_cast<evmc::bytes32>(Code().hash());
        if (out->code_hash == std::bit_cast<evmc::bytes32>(Code().hash())) out->code_hash = std::bit_cast<evmc::bytes32>(keccak(code));
    }
    return out;
}

evmc::bytes CallView::get_account_code(const evmc::address& address) const noexcept {
    const auto code = moved ? shown_code(*moved, std::bit_cast<Address>(address)) : Data{};
    if (!code.empty()) return {code.begin(), code.end()};
    return without_mark(WorldView::get_account_code(address));
}

// The state after one block, also while others are added. Made under the lock. Then each read takes it and puts back
// what the blocks since then changed.
struct Rpc::View : CallView {
    // Of one account, oldest first, by the blocks before `next`.
    struct Changes {
        uint64_t next;
        std::vector<const AccountUndo*> old;
    };
    const Rpc& rpc;
    static inline const n42::Account none;
    mutable std::map<Address, Changes> seen;
    mutable bool lost{}; // The undo data has gone, and all answers since then are wrong.

    // The header outlives the view.
    View(const Rpc& r, const Header& h, bool empty_accounts = false) : CallView(r.accounts, h, empty_accounts), rpc(r) { rpc.undone(h.number); }
    void check() const override { if (lost) throw Error{4444, "the state of the block was pruned during the call"}; }

    // Accounts to read instead, whose source is another view.
    const Accounts* changed{};

    void read(const evmc::address& name, auto take) const {
        const auto address = std::bit_cast<Address>(name);
        if (changed) {
            const auto it = changed->find(address);
            return take(it == changed->end() ? none : it->second, std::vector<const AccountUndo*>{});
        }
        const Turn turn(rpc.lock);
        if (!rpc.ready) lost = true;
        if (lost) return;
        const auto& blocks = rpc.blocks;
        const auto first = blocks.front().header.number, last = blocks.back().header.number;
        // The oldest undo data goes first.
        if (header.number < last && (header.number + 1 < first || !blocks[header.number + 1 - first].undo)) lost = true;
        auto& [next, old] = seen.try_emplace(address, Changes{header.number + 1, {}}).first->second;
        for (; !lost && next <= last; ++next) {
            const auto& undo = blocks[next - first].undo;
            if (!undo) lost = true;
            else if (const auto it = undo->find(address); it != undo->end()) old.push_back(&it->second);
        }
        if (lost) return;
        const auto* now = world.peek(address);
        take(now ? *now : none, old);
    }

    // With all its slots, for a reader without the lock.
    std::optional<n42::Account> account(const Address& address) const {
        n42::Account out;
        bool gone = false;
        read(std::bit_cast<evmc::address>(address), [&](const auto& now, const auto& old) {
            gone = old.empty() ? &now == &none : old[0]->none;
            out.nonce = now.nonce, out.balance = now.balance, out.code = now.code;
            if (now.storage.written()) now.storage.each([&](const auto& slot, const auto& value) { out.storage[slot] = value; });
            else out.storage = now.storage;
            if (!old.empty()) out.nonce = old[0]->nonce, out.balance = old[0]->balance, out.code = old[0]->code;
            for (const auto* change : old | std::views::reverse)
                for (const auto& [slot, value] : change->storage) {
                    if (value == Hash{}) out.storage.erase(slot);
                    else out.storage[slot] = value;
                }
        });
        return (empties ? gone : out.empty() && out.storage.empty()) ? std::nullopt : std::optional(std::move(out));
    }

    std::optional<Account> get_account(const evmc::address& address) const noexcept override {
        n42::Account then;
        bool has_storage = false, gone = false;
        read(address, [&](const auto& now, const auto& old) {
            then.nonce = now.nonce, then.balance = now.balance, then.code = now.code;
            if (!old.empty()) then.nonce = old[0]->nonce, then.balance = old[0]->balance, then.code = old[0]->code;
            gone = old.empty() ? &now == &none : old[0]->none;
            // Only asked of an account without nonce and code. With storage it can never get them, nor other storage.
            has_storage = !now.storage.empty() && !now.nonce && now.code.empty();
        });
        if (empties ? gone : then.empty()) return {};
        const auto& code = caller == std::bit_cast<Address>(address) ? Code() : then.code;
        return Account{then.nonce, word(then.balance), std::bit_cast<evmc::bytes32>(code.hash()), has_storage};
    }

    evmc::bytes get_account_code(const evmc::address& address) const noexcept override {
        Code code; // Shared, so that it is copied without the lock.
        read(address, [&](const auto& now, const auto& old) { code = old.empty() ? now.code : old[0]->code; });
        return without_mark({code.begin(), code.end()});
    }

    evmc::bytes32 get_storage(const evmc::address& address, const evmc::bytes32& key) const noexcept override {
        const auto slot = std::bit_cast<Hash>(key);
        Hash value{};
        read(address, [&](const auto& now, const auto& old) {
            for (const auto* change : old)
                if (const auto it = change->storage.find(slot); it != change->storage.end()) return void(value = it->second);
            value = now.storage.get(slot);
        });
        return std::bit_cast<evmc::bytes32>(value);
    }

    evmc::bytes32 get_block_hash(int64_t number) const noexcept override {
        if (!hashes_below) return WorldView::get_block_hash(number);
        const Turn turn(rpc.lock);
        if (!rpc.ready) lost = true;
        if (lost) return {};
        const auto first = rpc.blocks.front().header.number;
        if (number < int64_t(first) || uint64_t(number) >= hashes_below || hashes_below - number > 256) return {};
        return std::bit_cast<evmc::bytes32>(rpc.blocks[number - first].header.hash);
    }
    uint64_t hashes_below{}; // Take those before this height from the blocks, not from the contract that has them since Prague.
};

void Rpc::Budget::look(size_t cost) {
    if (searched < cost) failed("too much to search, ask for fewer blocks");
    searched -= cost;
}

std::optional<RpcBlock> rpc_block(Bytes encoded) {
    RpcBlock block{{}, encoded.size(), {}, {}, {}};
    auto fields = take(encoded, true);
    if (!fields || !encoded.empty()) return {};
    auto header = take(*fields, true), transactions = take(*fields, true);
    auto verifiers = take(*fields, true), rewards = take(*fields, true);
    if (!rewards || !transactions || !fields->empty() || !verifiers->empty()) return {};
    auto h = decode_header(list(*header));
    if (!h) return {};
    block.header = std::move(*h);
    while (!transactions->empty()) {
        auto raw = take(*transactions);
        if (!raw) return {};
        block.transactions.emplace_back(raw->begin(), raw->end());
    }
    while (!rewards->empty()) {
        auto entry = take(*rewards, true);
        auto recipient = entry ? take(*entry) : std::nullopt, amount = recipient ? take(*entry) : std::nullopt;
        if (!amount || recipient->size() != 20 || amount->size() > 32) return {};
        auto& reward = block.rewards.emplace_back();
        std::ranges::copy(*recipient, reward.address.begin());
        for (auto byte : *amount) reward.wei = (reward.wei << 8) | byte;
    }
    return block;
}

namespace {
// With what the maps and the allocator take, measured on 64 bits.
size_t footprint(const std::optional<Undo>& undo) {
    size_t size = 0;
    if (undo) for (const auto& [address, old] : *undo) size += 200 + 112 * old.storage.size();
    return size;
}
size_t footprint(const RpcBlock& block) {
    size_t size = sizeof(RpcBlock) + 100 + 50 * block.rewards.size() + footprint(block.undo);
    for (const auto& raw : block.transactions) size += 150 + raw.size();
    for (const auto& receipt : block.receipts) {
        size += 50;
        for (const auto& log : receipt.logs) size += 110 + 32 * log.topics.size() + log.data.size();
    }
    return size;
}
}

bool Rpc::add(RpcBlock block) {
    if (block.header.time < amsterdam_from) block.rules.osaka = true;
    if (block.receipts.size() != block.transactions.size() ||
        (!blocks.empty() && (block.header.number != blocks.back().header.number + 1 ||
                             block.header.parent != blocks.back().header.hash))) return false;
    const auto height = block.header.number;
    numbers[block.header.hash] = height;
    for (size_t i = 0; i < block.transactions.size(); ++i) places[keccak(block.transactions[i])] = {height, i};
    memory += footprint(block);
    blocks.push_back(std::move(block));
    newest = height;
    if (blocks.size() > limits.states) {
        auto& old = blocks[blocks.size() - 1 - limits.states].undo;
        memory -= footprint(old);
        old.reset();
    }
    while (blocks.size() > 1 && (blocks.size() > limits.blocks || memory > limits.memory)) {
        memory -= footprint(blocks.front());
        numbers.erase(blocks.front().header.hash);
        for (const auto& raw : blocks.front().transactions) places.erase(keccak(raw));
        blocks.pop_front();
    }
    return true;
}

void Rpc::clear() {
    blocks.clear();
    numbers.clear();
    places.clear();
    memory = 0;
}

std::string Rpc::answer(std::string_view request, RpcSession* session) {
    auto error = [](int code, std::string_view message) {
        return json::serialize(json::object{{"jsonrpc", "2.0"}, {"id", nullptr},
                                            {"error", {{"code", code}, {"message", message}}}});
    };
    boost::system::error_code failure;
    const auto parsed = json::parse(request, failure);
    if (failure) return error(-32700, "invalid JSON");
    Budget left{limits.request_gas, limits.searched};
    if (!parsed.is_array()) return json::serialize(answer_one(parsed, left, session));
    const auto& all = parsed.get_array();
    if (all.empty() || all.size() > limits.batch) return error(-32600, "empty batch or too many calls");
    std::string out = "[";
    for (const auto& one : all) {
        if (out.size() > limits.answer) return error(-32000, "answer too large");
        if (out.size() > 1) out += ',';
        out += json::serialize(answer_one(one, left, session));
    }
    return out + ']';
}

json::value Rpc::answer_one(const json::value& request, Budget& left, RpcSession* session) {
    json::object out{{"jsonrpc", "2.0"}, {"id", nullptr}};
    try {
        const auto* fields = request.if_object();
        if (!fields) throw Error{-32600, "expected a request object"};
        if (const auto* id = fields->if_contains("id"); id && !id->is_structured()) out["id"] = *id;
        const auto* method = fields->if_contains("method");
        const auto* params = fields->if_contains("params");
        if (!method || !method->is_string() || (params && !params->is_array()))
            throw Error{-32600, "expected a method and a parameter list"};
        const Turn turn(lock);
        if (!ready) failed("not ready");
        if (blocks.empty()) failed("no final block yet");
        out["result"] = call(method->get_string(), params ? params->get_array() : json::array(), left, session);
    } catch (const Error& e) {
        auto& error = out["error"].emplace_object();
        error = {{"code", e.code}, {"message", e.message}};
        if (e.data) error["data"] = *e.data;
    }
    return out;
}

// Final blocks have no newer candidates, so every tag names the newest one.
std::optional<uint64_t> Rpc::height_of(const json::value* block) const {
    if (!ready) failed("not ready"); // A call that runs for long comes here more than once.
    const auto latest = blocks.back().header.number;
    if (!block) return latest;
    if (const auto* fields = block->if_object()) {
        const auto* height = optional(*fields, "blockNumber");
        const auto* hash = optional(*fields, "blockHash");
        if (!height == !hash) bad("expected blockNumber or blockHash");
        return height_of(height ? height : hash);
    }
    const auto name = text(*block);
    if (named && name == "safe") return named->safe;
    if (named && name == "finalized") return named->finalized;
    if (name == "latest" || name == "pending" || name == "safe" || name == "finalized") return latest;
    if (name == "earliest") return 0;
    if (name.size() != 66) return quantity64(*block);
    const auto it = numbers.find(fixed<32>(*block));
    return it == numbers.end() ? std::nullopt : std::optional(it->second);
}

const RpcBlock* Rpc::find(const json::value* block) const {
    const auto height = height_of(block);
    if (!height || *height > blocks.back().header.number) return nullptr;
    const auto first = blocks.front().header.number;
    if (*height < first) throw Error{4444, "pruned history unavailable before block " + std::to_string(first)};
    return &blocks[*height - first];
}

// What the blocks after this height changed, newest first.
std::vector<const Undo*> Rpc::undone(uint64_t height) const {
    std::vector<const Undo*> out;
    for (auto block = blocks.rbegin(); block->header.number > height; ++block) {
        if (!block->undo || block + 1 == blocks.rend())
            throw Error{4444, "state is only available after blocks " + std::to_string(block->header.number) + " to " +
                              std::to_string(blocks.back().header.number)};
        out.push_back(&*block->undo);
    }
    return out;
}

std::pair<const Header&, const Accounts&> Rpc::state(std::optional<uint64_t> height, Accounts& past) const {
    const auto& head = blocks.back().header;
    if (!height || *height > head.number) failed("unknown block");
    if (*height == head.number && !accounts.is_fork()) return {head, accounts};
    past = accounts.before(undone(*height)); // What is read is loaded there and not in the accounts.
    return {blocks[*height - blocks.front().header.number].header, past};
}

namespace {
TraceOptions trace_options(const json::value* given, bool ethereum) {
    static const json::object none;
    const auto& options = given ? object(*given) : none;
    const auto* tracer = optional(options, "tracer");
    // Ethereum's clients write each instruction when no tracer is named.
    if (tracer ? text(*tracer) != "callTracer" : !ethereum) bad("only the callTracer is supported");
    const auto* config = optional(options, "tracerConfig");
    auto flag = [](const json::object& in, std::string_view name) {
        const auto* value = optional(in, name);
        if (value && !value->is_bool()) bad("expected a boolean");
        return value && value->get_bool();
    };
    const auto& own = config ? object(*config) : none;
    if (!ethereum && flag(own, "withLog")) bad("withLog is not supported");
    return {.calls = tracer != nullptr, .nested = !flag(own, "onlyTopCall"), .logs = flag(own, "withLog"), .stack = !flag(options, "disableStack"),
            .storage = !flag(options, "disableStorage"), .memory = flag(options, "enableMemory"), .returned = flag(options, "enableReturnData")};
}

struct Outermost {
    Address from;
    std::optional<Address> to;
    uint64_t nonce;
    Fee value;
    uint64_t gas, used;
    Bytes input;
    bool success;
};
json::object traced(Tracer& calls, const TraceOptions& options, size_t& room, const Outermost& call) {
    const auto text = 500 + 2 * (call.input.size() + calls.output.size());
    if (calls.full || room < text) failed("trace too large");
    room -= text;
    if (!options.calls) {
        const bool given = call.success || calls.status == EVMC_REVERT;
        return {{"gas", call.used}, {"failed", !call.success}, {"returnValue", given ? hex(calls.output) : "0x"}, {"structLogs", calls.instructions()}};
    }
    json::object frame{{"type", call.to ? "CALL" : "CREATE"}, {"from", hex(call.from)},
                       {"to", hex(call.to ? *call.to : created(call.from, call.nonce))}, {"value", number(call.value)}, {"gas", number(call.gas)},
                       {"gasUsed", number(call.used)}, {"input", hex(call.input)}};
    calls.finish(frame, call.success);
    return frame;
}

evmc_uint256be big(const Fee& value) { return intx::be::store<evmc::bytes32>(word(value)); }
}

json::value Rpc::trace(uint64_t height, std::optional<size_t> only, const json::value* given, Budget& left) {
    const auto rules = blocks[height - blocks.front().header.number].rules;
    const auto revision = revision_of(rules);
    const auto options = trace_options(given, rules.revision.has_value());
    if (!height) failed("genesis is not traceable");

    undone(height - 1); // Throws unless its parent is kept too.
    const auto place = height - blocks.front().header.number;
    const auto parent = blocks[place - 1].header; // The view refers to it.
    View view(*this, parent, rules.empty_accounts);
    if (rules.revision) view.hashes_below = height;
    auto during = rules;
    if (rules.revision) during.hashes = &view;
    during.falcon = true; // What is stored was checked.
    const auto h = blocks[place].header;
    const auto end = only ? *only + 1 : blocks[place].transactions.size();
    std::vector<std::pair<bool, uint64_t>> known; // Success and cumulative gas.
    size_t logs = 0;
    for (size_t i = 0; i < end; ++i) known.emplace_back(blocks[place].receipts[i].success, blocks[place].receipts[i].cumulative_gas);
    // The output of a precompile takes a second run.
    const auto cost = end ? 2 * known.back().second : 0;
    if (cost > left.gas) failed("the calls of this request use too much gas");
    left.gas -= cost;
    const Pause pause(lock);
    Accounts past([&](const Address& address) { return view.account(address); });
    const bool begun = revision < EVMC_CANCUN || run_system_calls(past, h, chain, nullptr, {}, during);
    view.check();
    if (!begun) failed("the replay differs from the block");
    json::array out;
    TransferGas gas;
    auto room = limits.answer;
    for (size_t i = 0; i < end; ++i) {
        const auto raw = [&] {
            const Turn turn(lock);
            if (!ready) failed("not ready");
            const auto first = blocks.front().header.number;
            if (height < first) throw Error{4444, "the block was pruned during the trace"};
            return blocks[height - first].transactions[i];
        }();
        const auto [tx, sender, v] = read(raw, chain);
        const bool wanted = !only || i == *only;
        Tracer calls(room, options, logs);
        calls.moved(revision, std::bit_cast<evmc::address>(sender), std::bit_cast<evmc::address>(tx.to ? *tx.to : created(sender, tx.nonce)), big(tx.value));
        auto receipt = wanted || rules.revision || rules.osaka ? std::nullopt : execute_transfer(past, gas, h, chain, raw);
        if (!receipt) receipt = execute_contract(past, gas, h, chain, raw, nullptr, wanted ? &calls : nullptr, during);
        view.check();
        if (!receipt || std::pair(receipt->success, receipt->cumulative_gas) != known[i])
            failed("the replay differs from the block");
        logs += receipt->logs.size();
        if (!wanted) continue;
        if (receipt->success && tx.to && builtin(rules.revision, *tx.to)) {
            evmc_message message{};
            message.gas = tx.gas;
            message.code_address = std::bit_cast<evmc::address>(*tx.to);
            message.input_data = tx.data.data();
            message.input_size = tx.data.size();
            const auto result = vmstate::call_precompile(revision, message);
            calls.output.assign(result.output_data, result.output_data + result.output_size);
        }
        auto frame = traced(calls, options, room, {sender, tx.to, tx.nonce, tx.value, tx.gas, receipt->cumulative_gas - (i ? known[i - 1].second : 0), tx.data, receipt->success});
        if (only) return frame;
        out.push_back(json::object{{"txHash", hex(keccak(raw))}, {"result", std::move(frame)}});
    }
    return out;
}

json::value Rpc::call(std::string_view method, const json::array& params, Budget& left, RpcSession* session) {
    const auto& head = blocks.back().header;
    Accounts past;
    auto account = [&](size_t block) -> const Account& {
        static const Account empty{};
        const auto address = fixed<20>(param(params, 0));
        const auto& then = state(height_of(optional(params, block)), past).second;
        const auto it = then.find(address);
        return it == then.end() ? empty : it->second;
    };
    if (method == "eth_chainId") return number(chain);
    if (method == "net_version") return json::value(std::to_string(chain));
    if (method == "web3_clientVersion") return "n42-c";
    if (method == "n42_getPQCapabilities" && !more)
        return {{"protocol", "n42-pq-v1"}, {"transactionType", "0x05"}, {"algorithm", "Falcon-512"}, {"signatureEncoding", "padded-666"},
                {"publicKeyMode", 0}, {"chainId", number(chain)}, {"enabled", head.number + 1 >= falcon_from}};
    if (method == "eth_blockNumber") return number(head.number);
    if (method == "eth_gasPrice" || method == "eth_maxPriorityFeePerGas") {
        const Fee tip = 1'000'000'000;
        if (method != "eth_gasPrice") return number(tip);
        const auto fee = next_fee(head.fee, head.used, head.limit);
        if (!fee) failed("base fee overflow");
        return number(*fee + tip);
    }
    if (method == "eth_syncing") return false;
    if (method == "eth_feeHistory") return fees(params, left);
    if (method == "eth_getBalance") return number(account(1).balance);
    if (method == "eth_getCode") return hex(account(1).code);
    if (method == "eth_getTransactionCount") {
        const auto nonce = account(1).nonce;
        const auto* block = optional(params, 1);
        const Turn turn(pool_lock);
        const auto next = pool && block && block->is_string() && text(*block) == "pending" ? pool->next_nonce(fixed<20>(params[0])) : std::nullopt;
        return number(std::max(nonce, next.value_or(0)));
    }
    if (method == "eth_getStorageAt") {
        return hex(account(2).storage.get(word32(param(params, 1))));
    }
    auto named = [&]() -> const json::value& {
        const auto& name = param(params, 0);
        if ((name.is_string() && name.get_string().size() == 66) != method.ends_with("ByHash"))
            bad("expected a block number or hash as the method says");
        return name;
    };
    if (method == "debug_traceBlockByNumber" || method == "debug_traceBlockByHash") {
        const auto* block = find(&named());
        if (!block) failed("unknown block");
        return trace(block->header.number, {}, optional(params, 1), left);
    }
    if (method == "debug_traceCall") return trace_call(params, left);
    if (method == "debug_traceTransaction") {
        const auto it = places.find(fixed<32>(param(params, 0)));
        if (it == places.end()) failed("transaction not found");
        return trace(it->second.number, it->second.index, optional(params, 1), left);
    }
    if (method == "eth_getBlockByNumber" || method == "eth_getBlockByHash") {
        const auto& name = named();
        const auto* full = optional(params, 1);
        if (full && !full->is_bool()) bad("expected a boolean");
        const auto* block = find(&name);
        return block ? json::value(block_json(*block, chain, full && full->get_bool())) : json::value();
    }
    if (method == "eth_getBlockTransactionCountByNumber" || method == "eth_getBlockTransactionCountByHash") {
        const auto* block = find(&param(params, 0));
        return block ? json::value(number(block->transactions.size())) : json::value();
    }
    if (method == "eth_getBlockReceipts") {
        const auto* block = find(&param(params, 0));
        if (!block) return nullptr;
        json::array out;
        for (size_t i = 0; i < block->receipts.size(); ++i) out.push_back(receipt_json(*block, chain, i));
        return out;
    }
    if (method == "eth_getTransactionByHash" || method == "eth_getRawTransactionByHash" ||
        method == "eth_getTransactionReceipt") {
        const auto hash = fixed<32>(param(params, 0));
        const auto it = places.find(hash);
        const auto* block = it == places.end() ? nullptr : &blocks[it->second.number - blocks.front().header.number];
        if (method == "eth_getTransactionReceipt")
            return block ? json::value(receipt_json(*block, chain, it->second.index)) : json::value();
        std::optional<Data> waiting; // A copy, as the pool goes on.
        if (!block && pool) {
            const Turn turn(pool_lock);
            if (const auto* found = pool->find(hash)) waiting = *found;
        }
        const auto* raw = block ? &block->transactions[it->second.index] : waiting ? &*waiting : nullptr;
        if (!raw) return nullptr;
        if (method == "eth_getRawTransactionByHash") return hex(*raw);
        return transaction_json(*raw, chain, block, block ? it->second.index : 0);
    }
    if (method == "eth_getLogs") {
        const auto& filter = object(param(params, 0));
        const auto *hash = optional(filter, "blockHash"), *from = optional(filter, "fromBlock"), *to = optional(filter, "toBlock");
        if (hash && (from || to)) bad("expected a block hash or a range");
        const auto wanted = query(filter);
        const auto* first = find(hash ? hash : from);
        const auto last = height_of(hash ? hash : to);
        // Ethereum's clients refuse ranges that are not all there.
        if (this->named && !hash && first && last && (*last > head.number || *last < first->header.number)) bad("invalid block range");
        if (this->named && !hash && !first && from && last) bad("block range extends beyond the head");
        if (!first || !last) failed("unknown block");
        return logs(wanted, first->header.number, *last, left);
    }
    if (method == "eth_newFilter") return new_filter(object(param(params, 0)));
    if (method == "eth_uninstallFilter") return filters.erase(std::string(text(param(params, 0)))) > 0;
    if (method == "eth_getFilterChanges") {
        const auto it = filters.find(text(param(params, 0)));
        if (it == filters.end()) failed("filter not found");
        auto& filter = it->second;
        filter.asked = ++asked;
        const auto first = blocks.front().header.number;
        if (filter.next < first) throw Error{4444, "pruned history unavailable before block " + std::to_string(first)};
        auto found = logs(filter.query, filter.next, filter.last, left);
        filter.next = std::max(filter.next, head.number + 1);
        return found;
    }
    if (method == "eth_subscribe" || method == "eth_unsubscribe") {
        if (!session) throw Error{-32601, "subscriptions need a WebSocket"};
        const auto name = text(param(params, 0));
        if (method == "eth_unsubscribe") return session->all.erase(std::string(name)) > 0;
        if (name != "newHeads" && name != "logs") bad("only newHeads and logs are supported");
        if (session->all.size() >= limits.subscriptions) failed("too many subscriptions");
        RpcSession::Subscription wanted{{}, head.number + 1};
        if (name == "logs") {
            const auto* filter = optional(params, 1);
            wanted.logs = query(filter ? object(*filter) : json::object());
        }
        const auto id = random_id();
        session->all.emplace(id, std::move(wanted));
        return json::value(id);
    }
    if (method == "eth_call" || method == "eth_estimateGas" || method == "eth_createAccessList") {
        const auto& wanted = object(param(params, 0));
        if (params.size() > 2) bad("state and block overrides are not supported");
        const auto* block = optional(params, 1);
        if (method == "eth_estimateGas") return number(estimate(wanted, block, left));
        if (method == "eth_createAccessList") return access_list(wanted, block, left);
        const auto result = execute(wanted, block, limits.gas, left);
        if (result.no_gas) failed("intrinsic gas too low");
        if (result.reverted) reverted(result.output);
        if (!result.success) failed("execution failed or ran out of gas");
        return hex(result.output);
    }
    if (method == "txpool_status") {
        const Turn turn(pool_lock);
        const auto queued = pool ? pool->behind_gaps() : 0;
        return {{"pending", number(pool ? pool->size() - queued : 0)}, {"queued", number(queued)}};
    }
    if (method == "txpool_content") {
        json::object pending, queued;
        std::vector<std::pair<Data, Pool::Listed>> all; // Copies, as the pool goes on.
        if (pool) {
            const Turn turn(pool_lock);
            for (const auto& one : pool->list(limits.pooled, limits.pooled_bytes)) all.emplace_back(*one.raw, one);
        }
        for (const auto& [raw, one] : all) {
            left.look(100); // Recovers the signer.
            auto& own = (one.ready ? pending : queued)[hex(one.sender)];
            if (own.is_null()) own.emplace_object();
            own.get_object()[std::to_string(one.nonce)] = transaction_json(raw, chain, nullptr, 0);
        }
        return {{"pending", std::move(pending)}, {"queued", std::move(queued)}};
    }
    if (method == "eth_sendRawTransaction") {
        if (!pool) failed("this node takes no transactions");
        const auto raw = bytes(param(params, 0));
        const auto fee = next_fee(head.fee, head.used, head.limit);
        if (!fee) failed("base fee overflow");
        const auto time = amsterdam_from ? next_slot(genesis_time, head.time, interval).value_or(UINT64_MAX) / 1000 : UINT64_MAX;
        std::optional<Turn> turn(std::in_place, pool_lock);
        const auto result = pool->add(raw, [&](const Address& address) {
            const auto* now = accounts.peek(address);
            return now ? SenderState{now->nonce, now->balance, !now->code.empty()} : SenderState{};
        }, *fee, head.number + 1, time);
        if (result == PoolResult::added && publish) publish(raw);
        turn.reset();
        if (result == PoolResult::invalid) failed(std::string(fault(raw, chain, time < amsterdam_from)));
        if (result != PoolResult::added) failed(pool_reasons[static_cast<size_t>(result)]);
        return hex(keccak(raw));
    }
    if (more) {
        if (method == "txpool_contentFrom") {
            const auto wanted = hex(fixed<20>(param(params, 0)));
            auto all = call("txpool_content", {}, left, session).get_object();
            for (auto& [state, senders] : all) {
                auto* own = senders.get_object().if_contains(wanted);
                senders = own ? json::object(own->get_object()) : json::object();
            }
            return all;
        }
        if (method == "eth_getStorageValues") {
            const auto& wanted = object(param(params, 0));
            const auto& then = state(height_of(optional(params, 1)), past).second;
            json::object out;
            size_t asked = 0;
            for (const auto& [name, slots] : wanted) {
                if (!slots.is_array()) bad("expected lists of slots");
                const auto it = then.find(fixed<20>(json::value(name)));
                auto& values = out[name].emplace_array();
                for (const auto& slot : slots.get_array()) {
                    if (++asked > 1024) bad("too many slots");
                    const auto key = word32(slot);
                    const auto held = it == then.end() ? codec::Hash{} : it->second.storage.get(key);
                    values.push_back(hex(held));
                }
            }
            if (!asked) bad("empty request");
            return out;
        }
        if (method == "eth_getTransactionByBlockHashAndIndex" || method == "eth_getTransactionByBlockNumberAndIndex") {
            const auto* block = find(&param(params, 0));
            const auto index = quantity64(param(params, 1));
            return block && index < block->transactions.size() ? json::value(transaction_json(block->transactions[index], chain, block, index)) : json::value();
        }
        if (method == "eth_simulateV1") {
            const auto* block = find(optional(params, 1));
            if (!block) failed("header not found");
            // As much as it may use.
            if (left.gas < limits.gas) failed("the calls of this request use too much gas");
            left.gas -= limits.gas;
            return *more(method, params, block);
        }
        if (method == "eth_getProof") {
            const auto* block = find(optional(params, 2));
            if (!block) failed("unknown block");
            fixed<20>(param(params, 0));
            const auto* keys = optional(params, 1);
            if (keys && (!keys->is_array() || keys->get_array().size() > 1024)) bad("expected at most 1024 storage keys");
            json::array slots;
            if (keys) for (const auto& key : keys->get_array()) slots.push_back(text(key) == "0x" ? hex(Hash{}) : hex(word32(key)));
            auto out = *more(method, {params[0], std::move(slots)}, block);
            // Each key as it came if it is a full one, otherwise as a number.
            if (keys) for (size_t i = 0; i < keys->get_array().size(); ++i) {
                auto& key = out.at("storageProof").at(i).at("key");
                if (text(keys->at(i)).size() < 65) key = number(quantity256(key));
            }
            return out;
        }
        if (method == "debug_getRawTransaction") return call("eth_getRawTransactionByHash", params, left, session);
        const bool of_block = method.starts_with("debug_getRaw") || method.starts_with("eth_getHeaderBy") || method.starts_with("eth_getUncleCountBy");
        const auto* block = of_block ? find(&param(params, 0)) : nullptr;
        if (of_block && !block) return nullptr;
        if (auto answer = more(method, params, block)) return *answer;
    }
    throw Error{-32601, "unknown method"};
}

Rpc::Query Rpc::query(const json::object& filter) {
    Query out;
    if (const auto* wanted = optional(filter, "address")) {
        if (wanted->is_array()) for (const auto& one : wanted->get_array()) out.addresses.insert(fixed<20>(one));
        else out.addresses.insert(fixed<20>(*wanted));
    }
    if (const auto* wanted = optional(filter, "topics")) {
        if (!wanted->is_array() || wanted->get_array().size() > 4) bad("expected at most four topics");
        for (const auto& place : wanted->get_array()) {
            auto& choices = out.topics.emplace_back();
            if (place.is_array()) for (const auto& one : place.get_array()) choices.insert(fixed<32>(one));
            else if (!place.is_null()) choices.insert(fixed<32>(place));
        }
    }
    size_t choices = out.addresses.size();
    for (const auto& place : out.topics) choices += place.size();
    if (choices > 1000) bad("too many addresses and topics");
    return out;
}

json::value Rpc::new_filter(const json::object& wanted) {
    if (optional(wanted, "blockHash")) bad("a filter takes no block hash");
    auto numbered = [&](std::string_view name) {
        const auto* block = optional(wanted, name);
        return block && text(*block).starts_with("0x") ? std::optional(quantity64(*block)) : std::nullopt;
    };
    const auto next = std::max(blocks.back().header.number + 1, numbered("fromBlock").value_or(0));
    Filter filter{query(wanted), next, numbered("toBlock").value_or(UINT64_MAX), ++asked};
    if (filters.size() >= limits.filters)
        filters.erase(std::ranges::min_element(filters, {}, [](const auto& one) { return one.second.asked; }));
    const auto name = random_id();
    filters.emplace(name, std::move(filter));
    return json::value(name);
}

bool Rpc::Query::matches(const Log& log) const {
    if (!addresses.empty() && !addresses.contains(log.address)) return false;
    if (topics.size() > log.topics.size()) return false;
    for (size_t t = 0; t < topics.size(); ++t)
        if (!topics[t].empty() && !topics[t].contains(log.topics[t])) return false;
    return true;
}

json::value Rpc::logs(const Query& query, uint64_t first, uint64_t last, Budget& left) const {
    json::array found;
    size_t size = 0;
    const auto start = blocks.front().header.number;
    for (auto n = first; n <= std::min(last, blocks.back().header.number); ++n) {
        left.look();
        const auto& block = blocks[n - start];
        size_t log_index = 0;
        for (size_t i = 0; i < block.receipts.size(); ++i) {
            left.look();
            std::optional<Hash> transaction;
            for (const auto& log : block.receipts[i].logs) {
                left.look();
                const auto index = log_index++;
                if (!query.matches(log)) continue;
                size += 800 + 2 * log.data.size();
                if (found.size() == limits.logs || size > limits.answer) failed("too many logs, ask for fewer blocks");
                if (!transaction) transaction = keccak(block.transactions[i]);
                found.push_back(log_json(block, *transaction, i, index, log));
            }
        }
    }
    return found;
}

// From the headers, whose gas used is that of the parent's execution, as the base fee takes it.
json::value Rpc::fees(const json::array& params, Budget& left) const {
    const auto& wanted = param(params, 0);
    boost::system::error_code failure;
    const auto count = wanted.is_string() ? quantity64(wanted) : wanted.to_number<uint64_t>(failure);
    if (failure) bad("expected a number of blocks");
    std::vector<double> shares;
    if (const auto* list = optional(params, 2)) {
        if (!list->is_array() || list->get_array().size() > 100) bad("expected at most 100 percentiles");
        for (const auto& one : list->get_array()) {
            const auto share = one.to_number<double>(failure);
            if (failure || !(share >= (shares.empty() ? 0 : shares.back()) && share <= 100)) bad("expected rising percentiles up to 100");
            shares.push_back(share);
        }
    }
    const auto* newest = find(optional(params, 1));
    if (!newest) failed("unknown block");
    const auto start = blocks.front().header.number, end = newest->header.number + 1;
    const auto first = std::max(start, end - std::min({count, end, uint64_t(1024)}));
    json::array prices, used, rewards;
    for (auto n = first; n < end; ++n) {
        left.look();
        const auto& block = blocks[n - start];
        const auto& h = block.header;
        prices.push_back(number(h.fee));
        used.push_back(double(h.used) / double(h.limit));
        if (shares.empty()) continue;
        std::vector<std::pair<Fee, uint64_t>> tips;
        uint64_t before = 0;
        for (size_t i = 0; i < block.transactions.size(); ++i) {
            left.look(16); // Decoding costs more than a look at a log.
            const auto tx = read(block.transactions[i], chain).tx;
            const auto total = block.receipts[i].cumulative_gas;
            tips.emplace_back(std::min(tx.tip, Fee(tx.fee - h.fee)), total - before);
            before = total;
        }
        std::ranges::sort(tips);
        // The tip of the transaction that reaches each share of the gas.
        auto& row = rewards.emplace_back(json::array()).get_array();
        auto at = tips.begin();
        uint64_t passed = at == tips.end() ? 0 : at->second;
        for (const auto share : shares) {
            while (at != tips.end() && std::next(at) != tips.end() && double(passed) < double(before) * share / 100) passed += (++at)->second;
            row.push_back(number(at == tips.end() ? Fee(0) : at->first));
        }
    }
    if (first < end) {
        const auto& h = newest->header;
        const auto next = next_fee(h.fee, h.used, h.limit);
        if (!next) failed("base fee overflow");
        prices.push_back(number(*next));
    }
    json::object out{{"oldestBlock", number(first)}, {"baseFeePerGas", std::move(prices)}, {"gasUsedRatio", std::move(used)}};
    if (!shares.empty()) out["reward"] = std::move(rewards);
    return out;
}

// Runs an unsigned call in the context of a block, on the state after it. Nothing is kept.
CallOutcome Rpc::execute(const json::object& call, const json::value* name, uint64_t gas, Budget& left, Touched* list) {
    const auto* block_asked = find(name);
    if (!block_asked) failed("unknown block");
    const auto head = block_asked->header;
    const auto rules = block_asked->rules;
    View view(*this, head, rules.empty_accounts);
    view.hashes_below = rules.revision ? head.number : 0;
    const Pause pause(lock);
    return run_call(call, head, rules, view, chain, left.gas, {.gas = std::min(gas, limits.gas), .list = list});
}

namespace {
// Why evmone refuses the transaction of a call.
[[noreturn]] void refuse_call(const std::error_code& why, bool simulated) {
    auto is = [&](vmstate::ErrorCode code) { return why == vmstate::make_error_code(code); };
    const auto text = is(vmstate::INSUFFICIENT_ACCOUNT_FUNDS) ? "insufficient funds for gas * price + value" : why.message();
    if (simulated) for (const auto& [name, code] : {std::pair{vmstate::NONCE_TOO_LOW, -38010}, {vmstate::NONCE_TOO_HIGH, -38011},
            {vmstate::INSUFFICIENT_MAX_FEE_PER_GAS, -38012}, {vmstate::INTRINSIC_GAS_TOO_LOW, -38013}, {vmstate::INSUFFICIENT_ACCOUNT_FUNDS, -38014},
            {vmstate::GAS_ALLOWANCE_EXCEEDED, -38015}, {vmstate::INITCODE_SIZE_EXCEEDED, -38025}, {vmstate::NONCE_IS_MAX, -32603}})
        if (is(name)) throw Error{code, text};
    failed(text);
}
}

CallOutcome run_call(const json::object& call, const Header& head, const BlockRules& rules, CallView& view, uint64_t chain,
                     uint64_t& left, const CallTerms& terms) {
    auto* const list = terms.list;
    auto* const tracer = terms.tracer;
    auto gas = terms.gas;
    const bool ethereum = rules.revision.has_value();
    const auto revision = revision_of(rules);
    const auto *authorizations = optional(call, "authorizationList"), *blobs = optional(call, "blobVersionedHashes");
    if (!ethereum && (authorizations || blobs)) bad(std::string(authorizations ? "authorizationList" : "blobVersionedHashes") + " is not supported");
    auto amount = [&](std::string_view name) {
        const auto* value = optional(call, name);
        return value ? quantity256(*value) : Fee(0);
    };
    auto who = [&](std::string_view name) {
        const auto* value = optional(call, name);
        return value ? std::optional(fixed<20>(*value)) : std::nullopt;
    };
    const auto price = amount("gasPrice");
    auto fee = amount("maxFeePerGas"), tip = amount("maxPriorityFeePerGas");
    const bool priced = optional(call, "maxFeePerGas") || optional(call, "maxPriorityFeePerGas");
    if (ethereum && priced && revision < EVMC_LONDON) failed("maxFeePerGas and maxPriorityFeePerGas are not valid before London is active");
    if (ethereum && !terms.simulated && !blobs && optional(call, "maxFeePerBlobGas")) failed("maxFeePerBlobGas specified without blobVersionedHashes");
    if (price && (fee || tip)) bad("gasPrice conflicts with EIP-1559 fees");
    if (price) fee = tip = price;
    if (tip > fee) bad("maxPriorityFeePerGas above maxFeePerGas");
    if (fee >> 128) bad("fee too large");

    vmstate::Transaction input{};
    using Type = vmstate::Transaction::Type;
    input.type = !ethereum || (terms.simulated && revision >= EVMC_LONDON && !authorizations && !blobs && !optional(call, "gasPrice")) || (priced && !authorizations && !blobs) ? Type::eip1559 : authorizations ? Type::set_code : blobs ? Type::blob :
        list || optional(call, "accessList") ? Type::access_list : Type::legacy;
    const auto sender = who("from").value_or(Address{});
    input.sender = std::bit_cast<evmc::address>(sender);
    if (const auto to = who("to")) input.to = std::bit_cast<evmc::address>(*to);
    input.chain_id = chain;
    if (const auto account = view.get_account(input.sender)) input.nonce = account->nonce;
    if (const auto* wanted = optional(call, "gas")) gas = std::min(gas, quantity64(*wanted));
    input.gas_limit = static_cast<int64_t>(std::min(gas, ethereum ? INT64_MAX : head.limit));
    input.max_gas_price = word(fee);
    input.max_priority_gas_price = word(tip);
    input.value = word(amount("value"));
    const auto *data = optional(call, "input"), *old = optional(call, "data");
    if (data && old && bytes(*data) != bytes(*old)) bad("input and data differ");
    if (data || old) {
        const auto code = bytes(data ? *data : *old);
        input.data.assign(code.begin(), code.end());
    }
    if (const auto* access = optional(call, "accessList")) {
        if (!access->is_array()) bad("expected an access list");
        for (const auto& entry : access->get_array()) {
            const auto *address = optional(object(entry), "address"), *keys = optional(object(entry), "storageKeys");
            if (!address || !keys || !keys->is_array()) bad("incomplete access list entry");
            auto& [account, slots] = input.access_list.emplace_back();
            account = std::bit_cast<evmc::address>(fixed<20>(*address));
            for (const auto& key : keys->get_array()) slots.push_back(std::bit_cast<evmc::bytes32>(word32(key)));
        }
    }

    if (blobs) {
        if (!blobs->is_array()) bad("expected blob hashes");
        for (const auto& hash : blobs->get_array()) input.blob_hashes.push_back(std::bit_cast<evmc::bytes32>(fixed<32>(hash)));
        input.max_blob_gas_price = word(amount("maxFeePerBlobGas"));
    }
    if (authorizations) {
        if (!authorizations->is_array()) bad("expected an authorization list");
        for (const auto& entry : authorizations->get_array()) {
            auto field = [&](std::string_view name) -> const json::value& {
                const auto* value = optional(object(entry), name);
                if (!value) bad("incomplete authorization");
                return *value;
            };
            input.authorization_list.push_back({word(quantity256(field("chainId"))), std::bit_cast<evmc::address>(fixed<20>(field("address"))),
                quantity64(field("nonce")), uint8_t(std::min<uint64_t>(quantity64(field("yParity")), 2)), word(quantity256(field("r"))), word(quantity256(field("s")))});
        }
    }

    if (list) {
        list->revision = rules.revision;
        list->warm = {sender, input.to ? std::bit_cast<Address>(*input.to) : created(sender, input.nonce)};
        for (const auto& [account, slots] : input.access_list) {
            auto& keys = list->all[std::bit_cast<Address>(account)];
            for (const auto& slot : slots) keys.insert(std::bit_cast<Hash>(slot));
        }
        list->tidy();
        input.access_list.clear();
        for (const auto& [address, keys] : list->all) {
            auto& [account, slots] = input.access_list.emplace_back();
            account = std::bit_cast<evmc::address>(address);
            for (const auto& key : keys) slots.push_back(std::bit_cast<evmc::bytes32>(key));
        }
    }

    auto block = block_info(head, chain, rules);
    if (blobs && !input.max_blob_gas_price) block.blob_base_fee = 0;
    const auto listed_fee = block.base_fee;
    if (!fee && !terms.validated) block.base_fee = 0; // A call without a price pays nothing.
    const auto* nonce = terms.simulated ? optional(call, "nonce") : nullptr;
    if (nonce && terms.validated) input.nonce = quantity64(*nonce);
    if (terms.simulated && input.nonce == UINT64_MAX) refuse_call(vmstate::make_error_code(vmstate::NONCE_IS_MAX), true);
    view.delegations = revision >= EVMC_PRAGUE;
    view.caller = sender; // Calls may come from an account with code.
    // Ethereum's clients let a call have more gas than its block or, in Osaka, one transaction.
    const int64_t room = ethereum ? INT64_MAX : block.gas_limit;
    const auto check = vmstate::validate_transaction(view, block, input, revision == EVMC_OSAKA ? EVMC_PRAGUE : revision,
                                                     room, room, ethereum ? rules.blob_limit : 0);
    view.caller.reset();
    view.check();
    if (const auto* why = std::get_if<std::error_code>(&check)) {
        if (!terms.simulated && *why == vmstate::make_error_code(vmstate::INTRINSIC_GAS_TOO_LOW)) return {.no_gas = true};
        refuse_call(*why, terms.simulated);
    }
    auto props = std::get<vmstate::TransactionProperties>(check);
    if (terms.simulated) props.execution_gas_limit += std::exchange(props.state_gas_limit, 0); // Without the limit of a transaction.
    // Precompiles run outside the VM, so a second run gets their output.
    const bool doubled = input.to && builtin(rules.revision, std::bit_cast<Address>(*input.to)) && !(view.moved && view.moved->off.contains(std::bit_cast<Address>(*input.to)));
    const bool twice = doubled && !terms.simulated; // There, one call has no more than twice its gas.
    if (uint64_t(input.gas_limit) * (1 + twice) > left) failed("the calls of this request use too much gas");

    OutputVM capture(list, &view);
    if (terms.simulated && listed_fee != block.base_fee) capture.fee = intx::be::store<evmc::uint256be>(intx::uint256(listed_fee));
    evmc::VM vm{tracer ? static_cast<evmc_vm*>(tracer) : &capture};
    if (tracer) tracer->moved(revision, input.sender, input.to ? *input.to : std::bit_cast<evmc::address>(created(sender, input.nonce)), intx::be::store<evmc::bytes32>(input.value));
    auto receipt = vmstate::transition(view, block, view, input, revision, vm, props);
    left -= receipt.gas_used * (1 + twice);
    if (list) list->tidy();
    if (doubled && receipt.status == EVMC_SUCCESS) {
        vmstate::State state{view};
        vmstate::Host host{revision, vm, state, block, view, input};
        evmc_message message{};
        message.gas = props.execution_gas_limit;
        message.state_gas = props.state_gas_limit;
        message.recipient = message.code_address = *input.to;
        message.sender = input.sender;
        message.input_data = input.data.data();
        message.input_size = input.data.size();
        const auto result = host.call(message);
        (tracer ? tracer->output : capture.output).assign(result.output_data, result.output_data + result.output_size);
    }
    view.check();
    // What it took before refunds.
    const auto most = std::max({receipt.gas_used, int64_t(capture.gas_left ? input.gas_limit - *capture.gas_left : 0)});
    if (nonce) input.nonce = quantity64(*nonce);
    return {receipt.status == EVMC_SUCCESS, receipt.status == EVMC_REVERT, false, uint64_t(receipt.gas_used), uint64_t(most),
            std::move(capture.output), std::move(input), std::move(receipt)};
}

Data encode_unsigned(const vmstate::Transaction& tx) {
    using Type = vmstate::Transaction::Type;
    Data fields;
    auto field = [&](const auto& value) { append(fields, rlp(value)); };
    auto amount = [](const intx::uint256& value) {
        const auto wide = intx::be::store<evmc::bytes32>(value);
        return rlp(Bytes(wide.bytes).subspan(std::ranges::find_if(wide.bytes, [](auto b) { return b != 0; }) - wide.bytes));
    };
    auto add = [&](const intx::uint256& value) { append(fields, amount(value)); };
    if (tx.type != Type::legacy) field(tx.chain_id);
    field(tx.nonce);
    if (tx.type != Type::legacy && tx.type != Type::access_list) add(tx.max_priority_gas_price);
    add(tx.max_gas_price);
    field(uint64_t(tx.gas_limit));
    field(tx.to ? Bytes(tx.to->bytes) : Bytes{});
    add(tx.value);
    field(Bytes(tx.data));
    if (tx.type != Type::legacy) {
        Data all;
        for (const auto& [address, keys] : tx.access_list) {
            Data slots;
            for (const auto& key : keys) append(slots, rlp(Bytes(key.bytes)));
            auto entry = rlp(Bytes(address.bytes));
            append(entry, list(slots));
            append(all, list(entry));
        }
        append(fields, list(all));
    }
    if (tx.type == Type::blob) {
        add(tx.max_blob_gas_price);
        Data all;
        for (const auto& hash : tx.blob_hashes) append(all, rlp(Bytes(hash.bytes)));
        append(fields, list(all));
    }
    if (tx.type == Type::set_code) {
        Data all;
        for (const auto& given : tx.authorization_list) {
            auto entry = amount(given.chain_id);
            append(entry, rlp(Bytes(given.addr.bytes)));
            append(entry, rlp(given.nonce));
            for (const auto& value : {intx::uint256(given.y_parity), given.r, given.s}) append(entry, amount(value));
            append(all, list(entry));
        }
        append(fields, list(all));
    }
    for (int i = 0; i < 3; ++i) add(0);
    Data out;
    if (tx.type != Type::legacy) out.push_back(uint8_t(tx.type));
    append(out, list(fields));
    return out;
}

// The accounts as the caller wants them to be before a call.
void override_state(Accounts& accounts, const json::object& wanted, int revision, Moved* moved) {
    for (const auto& [name, given] : wanted) {
        const auto address = fixed<20>(json::value(name));
        auto& account = accounts[address];
        const auto& fields = object(given);
        if (optional(fields, "state") && optional(fields, "stateDiff")) bad("both state and stateDiff");
        if (moved && builtin(revision, address)) moved->off.insert(address);
        for (const auto& [field, value] : fields) {
            if (value.is_null()) continue;
            if (field == "nonce") account.nonce = quantity64(value);
            else if (field == "code") account.code = bytes(value);
            else if (field == "balance") account.balance = quantity256(value);
            else if (field == "movePrecompileToAddress" && moved) {
                const auto to = fixed<20>(value);
                if (!builtin(revision, address)) failed("account " + std::string(name) + " is not a precompile");
                if (to == address) throw Error{-38022, "a precompile cannot move to its own address"};
                for (const auto& [other, ignored] : wanted) if (fixed<20>(json::value(other)) == to) failed("account " + std::string(hex(to)) + " is already overridden");
                moved->at[to] = address;
                if (builtin(revision, to)) moved->off.insert(to);
            } else if (field == "state" || field == "stateDiff") {
                if (field == "state") account.storage.clear();
                for (const auto& [slot, held] : object(value)) {
                    const auto key = word32(json::value(slot)), word = word32(held);
                    if (word == Hash{}) account.storage.erase(key);
                    else account.storage[key] = word;
                }
            } else bad("unknown field " + std::string(field) + " in a state override");
        }
    }
}

json::value Rpc::trace_call(const json::array& params, Budget& left) {
    const auto& call = object(param(params, 0));
    const auto* block = find(optional(params, 1));
    if (!block) failed("unknown block");
    if (!block->rules.revision) throw Error{-32601, "unknown method"};
    const auto* given = optional(params, 2);
    const auto options = trace_options(given, true);
    if (given && optional(object(*given), "blockOverrides")) bad("block overrides are not supported");
    const auto* state = given ? optional(object(*given), "stateOverrides") : nullptr;
    const auto head = block->header;
    const auto rules = block->rules;
    const View base(*this, head, rules.empty_accounts);
    View view(*this, head, rules.empty_accounts);
    view.hashes_below = head.number;
    const Pause pause(lock);
    Accounts staged([&](const Address& address) { return base.account(address); });
    if (state) override_state(staged, object(*state), *rules.revision);
    view.changed = &staged;
    auto room = limits.answer;
    Tracer calls(room, options);
    const auto result = run_call(call, head, rules, view, chain, left.gas, {.gas = limits.gas, .tracer = &calls});
    base.check();
    if (result.no_gas) failed("intrinsic gas too low");
    const auto& sent = result.sent;
    Fee value;
    const auto word = intx::be::store<evmc::bytes32>(sent.value);
    import_bits(value, word.bytes, word.bytes + 32);
    return traced(calls, options, room, {std::bit_cast<Address>(sent.sender), sent.to ? std::optional(std::bit_cast<Address>(*sent.to)) : std::nullopt, sent.nonce,
                                         value, uint64_t(sent.gas_limit), result.used, {sent.data.data(), sent.data.size()}, result.success});
}

// Run with the list of the run before until it stays the same, since what a call touches can depend on it.
json::value Rpc::access_list(const json::object& call, const json::value* block, Budget& left) {
    Touched list;
    CallOutcome result;
    for (bool same = false; !same;) {
        const auto before = list.all;
        result = execute(call, block, limits.gas, left, &list);
        if (result.no_gas) failed("intrinsic gas too low");
        same = list.all == before;
    }
    json::array out;
    for (const auto& [address, keys] : list.all) {
        json::array slots;
        for (const auto& key : keys) slots.push_back(hex(key));
        out.push_back({{"address", hex(address)}, {"storageKeys", std::move(slots)}});
    }
    json::object answer{{"accessList", std::move(out)}, {"gasUsed", number(result.used)}};
    if (result.reverted) answer["error"] = "execution reverted";
    else if (!result.success) answer["error"] = "execution failed or ran out of gas";
    return answer;
}

// The least gas that succeeds, or at most 1/64 more.
uint64_t Rpc::estimate(const json::object& call, const json::value* block, Budget& left) {
    const auto* asked = find(block);
    const auto revision = asked ? asked->rules.revision : std::nullopt;
    auto most = std::min(limits.gas, (revision ? *asked : blocks.back()).header.limit);
    if (asked && revision_of(asked->rules) == EVMC_OSAKA) most = std::min<uint64_t>(most, vmstate::MAX_TX_GAS_LIMIT);
    if (const auto* gas = optional(call, "gas")) most = std::min(most, quantity64(*gas));
    const auto result = execute(call, block, most, left);
    if (result.no_gas) failed("intrinsic gas too low");
    if (result.reverted) reverted(result.output);
    if (!result.success) failed("execution failed or ran out of gas");
    // Most calls need what they pay. Others need more on the way, or get a refund.
    auto few = result.used;
    // When a block came in between, a call after the newest one goes on after that.
    auto enough = [&](uint64_t gas) { return execute(call, block, gas, left).success; };
    if (enough(few)) return few;
    while (most - few > most / 64) {
        const auto middle = few + (most - few) / 2;
        (enough(middle) ? most : few) = middle;
    }
    return most;
}

std::vector<std::string> RpcSession::news() {
    std::vector<std::string> out;
    size_t size = 0;
    const Turn turn(rpc.lock);
    if (!rpc.ready) return out;
    for (auto& [id, wanted] : all) {
        auto tell = [&](json::value about) {
            out.push_back(json::serialize(json::object{{"jsonrpc", "2.0"}, {"method", "eth_subscription"},
                                                       {"params", {{"subscription", id}, {"result", std::move(about)}}}}));
            size += out.back().size();
        };
        for (; wanted.block <= rpc.blocks.back().header.number; ++wanted.block, wanted.told = 0) {
            const auto first = rpc.blocks.front().header.number;
            if (wanted.block < first) throw std::runtime_error("the connection fell behind the kept blocks");
            const auto& block = rpc.blocks[wanted.block - first];
            size_t index = 0;
            if (!wanted.logs) tell(header_json(block.header));
            else for (size_t i = 0; i < block.receipts.size(); ++i) {
                std::optional<Hash> transaction;
                for (const auto& log : block.receipts[i].logs) {
                    if (index++ < wanted.told || !wanted.logs->matches(log)) continue;
                    if (!transaction) transaction = keccak(block.transactions[i]);
                    tell(log_json(block, *transaction, i, index - 1, log));
                    wanted.told = index;
                    if (size > 1 << 20) return out;
                }
            }
            if (size > 1 << 20) {
                ++wanted.block, wanted.told = 0;
                return out;
            }
        }
    }
    return out;
}
}
