#include "rpc.hpp"
#include "block_zero.hpp"
#include "recording.hpp"
#include "transaction.hpp"
#include "vm_block.hpp"
#include <algorithm>
#include <atomic>
#include <boost/json.hpp>
#include <fstream>
#include <iomanip>
#include <set>
#include <iostream>
#include <sstream>
#include <thread>

using namespace n42;
using namespace n42::codec;
namespace json = boost::json;

#define CHECK(x) do { if (!(x)) { std::cerr << "Failed line " << __LINE__ << '\n'; return 1; } } while (0)

static json::value ask(Rpc& rpc, std::string_view method, std::string_view params = "[]") {
    return json::parse(rpc.answer(R"({"jsonrpc":"2.0","id":7,"method":")" + std::string(method) + R"(","params":)" +
                                  std::string(params) + "}"));
}
static json::value result(Rpc& rpc, std::string_view method, std::string_view params = "[]") {
    auto answer = ask(rpc, method, params);
    if (!answer.as_object().contains("result")) std::cerr << method << ' ' << params << ' ' << answer << '\n';
    return answer.at("result");
}
static int64_t code(Rpc& rpc, std::string_view method, std::string_view params = "[]") {
    auto answer = ask(rpc, method, params);
    const auto* error = answer.as_object().if_contains("error");
    return error ? error->at("code").as_int64() : 0;
}
static std::string quoted(const json::value& value) { return "[" + json::serialize(value) + "]"; }
static uint64_t integer(const json::value& value) { return std::stoull(std::string(value.as_string()), nullptr, 16); }

static int calls() {
    // Calldata word 0 is stored at slot 0 when present. The old value is returned.
    const auto store = unhex("0x600054600052366000146013576000356000555b60206000f3");
    // Reverts with one word.
    const auto revert = unhex("0x602a60005260206000fd");
    Accounts accounts;
    auto at = [](unsigned char n) { Address a{}; a[0] = 0xaa; a.back() = n; return a; };
    accounts[at(1)].balance = 1'000'000'000'000'000'000;
    accounts[at(1)].nonce = 3;
    accounts[at(2)].code = store;
    accounts[at(2)].storage[Hash{}] = [] { Hash h{}; h.back() = 9; return h; }();
    accounts[at(3)].code = revert;
    accounts[at(3)].balance = 5;
    Header head{};
    head.number = 40;
    head.limit = 30'000'000;
    head.fee = 1'000'000'000;
    Rpc rpc(7742, accounts);
    CHECK(code(rpc, "eth_blockNumber") == -32000 && rpc.add({head, 0, {}, {}, {}}));
    rpc.ready = false;
    CHECK(json::parse(rpc.answer(R"({"id":7,"method":"eth_blockNumber"})")).at("error").at("message") == "not ready");
    rpc.ready = true;
    const std::string one = "0xaa00000000000000000000000000000000000001", two = "0xaa00000000000000000000000000000000000002",
                      three = "0xaa00000000000000000000000000000000000003";
    auto params = [](std::string fields) { return "[{" + fields + R"(},"latest"])"; };

    CHECK(result(rpc, "eth_chainId") == "0x1e3e" && result(rpc, "net_version") == "7742");
    CHECK(result(rpc, "eth_blockNumber") == "0x28");
    CHECK(result(rpc, "eth_getBalance", R"([")" + one + R"("])") == "0xde0b6b3a7640000");
    CHECK(result(rpc, "eth_getTransactionCount", R"([")" + one + R"(","pending"])") == "0x3");
    CHECK(result(rpc, "eth_getBalance", R"([")" + std::string("0x") + std::string(40, '1') + R"(",null])") == "0x0");
    CHECK(result(rpc, "eth_getCode", R"([")" + three + R"(","0x28"])") == "0x602a60005260206000fd");
    const std::string nine = "0x" + std::string(63, '0') + "9";
    CHECK(result(rpc, "eth_getStorageAt", R"([")" + two + R"(","0x0","latest"])") == json::value(nine));
    CHECK(code(rpc, "eth_getBalance", R"([")" + one + R"(","0x27"])") == 4444);
    CHECK(code(rpc, "eth_getBalance", R"([")" + one + R"(","0x29"])") == -32000);

    // Calls change nothing and see the state after the block.
    const json::value forty_two("0x" + std::string(62, '0') + "2a");
    const auto word = "0x" + std::string(62, '0') + "11";
    CHECK(result(rpc, "eth_call", params(R"("to":")" + two + R"(","data":")" + word + "\"")) == json::value(nine));
    CHECK(result(rpc, "eth_call", params(R"("from":")" + three + R"(","to":")" + two + "\"")) == json::value(nine));
    CHECK(accounts.at(at(2)).storage.get(Hash{}).back() == 9 && accounts.at(at(1)).nonce == 3);
    auto reverted = ask(rpc, "eth_call", params(R"("to":")" + three + "\""));
    CHECK(reverted.at("error").at("code") == 3 && reverted.at("error").at("data") == forty_two);
    CHECK(code(rpc, "eth_estimateGas", params(R"("to":")" + three + "\"")) == 3);
    // The text of Error(string) goes into the message, with only plain characters.
    auto reason = [&](const std::string& length) {
        accounts[at(6)].code = unhex("0x6064600c60003960646000fd08c379a0" + std::string(62, '0') + "20" + std::string(64 - length.size(), '0') +
                                     length + "6e6f0a" + std::string(58, '0'));
        const auto answer = ask(rpc, "eth_call", params(R"("to":"0xaa00000000000000000000000000000000000006")"));
        return answer.at("error").at("message");
    };
    CHECK(reason("3") == "execution reverted: no?" && reason("0") == "execution reverted");
    CHECK(reason("21") == "execution reverted" && reason(std::string(64, 'f')) == "execution reverted");
    CHECK(result(rpc, "eth_syncing") == false);
    // Creation returns the deployed code, and a precompile its output.
    CHECK(result(rpc, "eth_call", params(R"("input":"0x602a60005260206000f3")")) == forty_two);
    CHECK(result(rpc, "eth_call", params(R"("to":"0x0000000000000000000000000000000000000004","data":"0x1234")")) == "0x1234");
    // Value and prices need a balance. Without a price nothing is paid.
    CHECK(code(rpc, "eth_call", params(R"("from":")" + two + R"(","to":")" + one + R"(","value":"0x1")")) == -32000);
    CHECK(code(rpc, "eth_call", params(R"("from":")" + one + R"(","to":")" + two + R"(","gasPrice":"0x1")")) == -32000);
    CHECK(result(rpc, "eth_call", params(R"("from":")" + one + R"(","to":")" + two + R"(","gasPrice":"0x3b9aca00")")) == json::value(nine));
    CHECK(code(rpc, "eth_call", params(R"("to":")" + two + R"(","gas":"0x64")")) == -32000);
    CHECK(code(rpc, "eth_call", params(R"("to":")" + two + R"(","data":"0x01","input":"0x02")")) == -32602);

    // The estimate succeeds and is close to the least gas.
    for (auto fields : {R"("from":")" + one + R"(","to":")" + two + R"(","data":")" + word + "\"",
                        R"("from":")" + one + R"(","to":")" + one + R"(","value":"0x1")",
                        R"("from":")" + one + R"(","to":"0x1234567812345678123456781234567812345678","value":"0x1")",
                        R"("from":")" + one + R"(","data":"0x602a60005260206000f3")"}) {
        const auto gas = integer(result(rpc, "eth_estimateGas", params(fields)));
        auto with = [&](uint64_t gas) {
            std::ostringstream hex;
            hex << std::hex << gas;
            return code(rpc, "eth_call", params(fields + R"(,"gas":"0x)" + hex.str() + "\""));
        };
        CHECK(!with(gas) && with(gas - gas / 32 - 1) == -32000);
    }

    // An access list names what the call touches when it carries that list. Here a warm slot 5 leads to account 3.
    // The caller, a precompile, the contract itself and the one it creates are not named, but slots always are.
    const std::string seven = "0xaa00000000000000000000000000000000000007", fifth = "0x" + std::string(63, '0') + "5";
    const auto touching = "0x5a6005545" "05a90036103e810602657" "73" + three.substr(2) + "31505b73" + two.substr(2) +
                          "3150333150600431503031506000600060" "00f050";
    auto listed = [&](const std::string& end, const std::string& fields = "") {
        accounts[at(7)].code = unhex(touching + end);
        return result(rpc, "eth_createAccessList", params(R"("from":")" + one + R"(","to":")" + seven + "\"" + fields)).as_object();
    };
    const auto whole = json::parse(R"([{"address":")" + two + R"(","storageKeys":[]},{"address":")" + three +
                                   R"(","storageKeys":[]},{"address":")" + seven + R"(","storageKeys":[")" + fifth + "\"]}]");
    const auto touched = listed("00");
    CHECK(touched.at("accessList") == whole && !touched.contains("error"));
    CHECK(touched.at("gasUsed") == result(rpc, "eth_estimateGas", params(R"("from":")" + one + R"(","to":")" + seven +
                                                                        R"(","accessList":)" + json::serialize(whole))));
    // What the caller lists stays, and a failed call has a list too.
    const auto more = listed("602a60005260206000fd", R"(,"accessList":[{"address":")" + one + R"(","storageKeys":[]},{"address":")" +
                             two + R"(","storageKeys":[")" + nine + "\"]}]");
    CHECK(more.at("error") == "execution reverted" && integer(more.at("gasUsed")) > 21'000);
    CHECK(more.at("accessList").at(0).at("storageKeys") == json::array{json::value(nine)} && more.at("accessList").as_array().size() == 3);
    CHECK(listed("fe").at("error") == "execution failed or ran out of gas" && listed("fe").at("accessList") == whole);
    CHECK(result(rpc, "eth_createAccessList", params(R"("from":")" + one + R"(","to":")" + two + R"(","value":"0x1")")).at("accessList").as_array().size() == 1);
    CHECK(result(rpc, "eth_createAccessList", params(R"("from":")" + one + R"(","to":")" + one + "\"")).at("accessList").as_array().empty());
    CHECK(code(rpc, "eth_createAccessList", params(R"("to":")" + two + R"(","gas":"0x64")")) == -32000);

    // Requests.
    CHECK(json::parse(rpc.answer("{")).at("error").at("code") == -32700);
    CHECK(json::parse(rpc.answer("[]")).at("error").at("code") == -32600);
    CHECK(json::parse(rpc.answer("1")).at("error").at("code") == -32600);
    CHECK(json::parse(rpc.answer(R"({"id":"x","method":"eth_blockNumber","params":{}})")).at("error").at("code") == -32600);
    CHECK(code(rpc, "eth_nothing") == -32601 && code(rpc, "eth_getBalance") == -32602);
    CHECK(code(rpc, "eth_getBalance", R"(["0x12"])") == -32602 && code(rpc, "eth_getBalance", "[5]") == -32602);
    CHECK(code(rpc, "eth_sendRawTransaction", R"(["0x00"])") == -32000);
    const auto batch = json::parse(rpc.answer(R"([{"id":1,"method":"eth_chainId"},{"id":"b","method":"no"},7])")).as_array();
    CHECK(batch.size() == 3 && batch[0].at("id") == 1 && batch[1].at("id") == "b" && batch[2].at("id").is_null());
    std::string many = "[7";
    for (int i = 0; i < 100; ++i) many += ",7";
    CHECK(json::parse(rpc.answer(many + "]")).is_object());

    // One request cannot run more than its share.
    accounts[at(4)].code = unhex("0x5b600056"); // Loops until its gas ends.
    std::string loops = "[";
    for (int i = 0; i < 20; ++i)
        loops += std::string(i ? "," : "") + R"({"id":1,"method":"eth_call","params":[{"to":"0xaa00000000000000000000000000000000000004"}]})";
    const auto answers = json::parse(rpc.answer(loops + "]")).as_array();
    CHECK(answers.front().at("error").at("message") == "execution failed or ran out of gas");
    CHECK(answers.back().at("error").at("message") == "the calls of this request use too much gas");
    // A precompile runs twice and needs twice its gas limit, which the first of these calls no longer leaves.
    RpcLimits tight;
    tight.gas = 100'000;
    tight.request_gas = 205'000;
    Rpc small(7742, accounts, nullptr, tight);
    CHECK(small.add({head, 0, {}, {}, {}}));
    auto twice = [&](std::string_view to) {
        const auto call = R"({"id":1,"method":"eth_call","params":[{"to":")" + std::string(to) + R"("}]})";
        return json::parse(small.answer("[" + call + "," + call + "]")).as_array();
    };
    CHECK(twice(two)[1].as_object().contains("result"));
    const auto precompiles = twice("0x0000000000000000000000000000000000000004");
    CHECK(precompiles[0].as_object().contains("result"));
    CHECK(precompiles[1].at("error").at("message") == "the calls of this request use too much gas");

    // A call in the past sees the state and the header of its block, and an estimate the same.
    {
        Accounts now;
        now[at(1)].code = unhex("0x4360005260005460205260406000f3"); // The block number and slot 0.
        now[at(2)].code = unhex("0x60005415600857005b600160015500"); // Writes slot 1 when slot 0 is empty.
        Rpc past(7742, now);
        Header h = head;
        CHECK(past.add({h, 0, {}, {}, {}}));
        for (unsigned char n = 1; n <= 3; ++n) {
            const auto before = now;
            for (unsigned char a : {1, 2}) now[at(a)].storage[Hash{}] = [&] { Hash v{}; v.back() = n; return v; }();
            h.parent = h.hash;
            h.hash[0] = n;
            ++h.number;
            CHECK(past.add({h, 0, {}, {}, {}, undo(before, now)}));
        }
        for (int n = 0; n <= 3; ++n) {
            const auto height = json::serialize(json::value("0x2" + std::string(1, "89ab"[n])));
            CHECK(result(past, "eth_call", R"([{"to":")" + one + "\"}," + height + "]") ==
                  json::value("0x" + std::string(62, '0') + "2" + "89ab"[n] + std::string(63, '0') + char('0' + n)));
            const auto gas = integer(result(past, "eth_estimateGas", R"([{"to":")" + two + "\"}," + height + "]"));
            CHECK((gas > 100'000) == !n);
        }
        CHECK(now.at(at(2)).storage.get(Hash{}).back() == 3 && !now.at(at(2)).storage.contains([] { Hash v{}; v.back() = 1; return v; }()));
    }

    {
        // A voter never waits. After too many tries in vain the next query lets it in first, or waits out its patience.
        for (const bool comes : {true, false}) {
            StateLock one;
            one.patience = std::chrono::milliseconds(comes ? 60'000 : 50);
            one.lock_query();
            for (int i = 0; i < 16; ++i) CHECK(!one.try_lock());
            one.unlock();
            std::atomic_bool in = false;
            std::thread query([&] { one.lock_query(); in = true; one.unlock(); });
            if (comes) {
                std::this_thread::sleep_for(std::chrono::milliseconds(50));
                const bool before = in, got = one.try_lock();
                if (got) one.unlock();
                query.join();
                CHECK(!before && got);
            } else query.join();
            CHECK(in && one.try_lock());
        }
    }

    // A change doesn't wait for a batch or an estimate.
    StateLock lock;
    rpc.lock = &lock;
    // Runs for a while and wants more gas than it uses.
    accounts[at(5)].code = unhex("0x5a62989680116100ff57620300005b6001900380600e5700");
    auto turns = [&](std::string request) {
        std::atomic_bool begun = false, done = false;
        std::string text;
        std::thread caller([&] { begun = true; text = rpc.answer(request); done = true; });
        size_t turns = 0;
        while (!done) {
            std::this_thread::sleep_for(std::chrono::microseconds(50));
            std::lock_guard change(lock);
            accounts[at(1)].nonce = turns += begun && !done;
        }
        caller.join();
        return text.find("result") == text.npos ? 0 : turns;
    };
    // On a loaded machine the other thread can get too little time in one call.
    auto shares = [&](const std::string& request) {
        const auto end = std::chrono::steady_clock::now() + std::chrono::seconds(20);
        while (turns(request) < 4) if (std::chrono::steady_clock::now() > end) return false;
        return true;
    };
    const std::string five = R"("params":[{"to":"0xaa00000000000000000000000000000000000005"}]})", five_call = R"({"id":1,"method":"eth_call",)" + five;
    CHECK(shares("[" + five_call + "," + five_call + "," + five_call + "," + five_call + "]"));
    CHECK(shares(R"({"id":1,"method":"eth_estimateGas",)" + five));
    CHECK(shares(five_call)); // Nor for the execution itself.
    return 0;
}

// A call sees the state after its block while blocks are added that change or remove every account.
static int calls_between_blocks() {
    const unsigned count = 1000;
    auto word = [](unsigned value) {
        Hash out{};
        out[30] = value >> 8, out[31] = value;
        return out;
    };
    Accounts first;
    Address sum{}, slots{};
    sum[0] = 0xcc, slots[0] = 0xdd;
    for (unsigned i = 1; i <= count; ++i) {
        Address one{};
        one[0] = 0xbb, one[18] = i >> 8, one[19] = i;
        first[one].code = Data{0x61, one[18], one[19], 0x5f, 0x52, 0x60, 0x20, 0x5f, 0xf3}; // Returns i.
        first[sum].storage[word(i)] = first[slots].storage[word(i)] = word(3 * i);
    }
    // Adds up its slots and what the other accounts return, from the last one down.
    first[sum].code = unhex("0x5f6103e85b80549091019060205f5f5f8473bb" + std::string(38, '0') +
                            "015afa505f51909101906001900380600457505f5260205ff3");
    // Only its slots.
    first[slots].code = unhex("0x5f6103e85b8054909101906001900380600457505f5260205ff3");
    auto request = [&](std::string_view to) {
        return R"({"id":1,"method":"eth_call","params":[{"to":"0x)" + std::string(to) + std::string(38, '0') + R"("},"0x1"]})";
    };
    const std::string requests[] = {request("cc"), request("dd")};
    for (const size_t states : {1000, 2, 2, 2, 2, 2, 2, 2, 2}) {
        auto now = first;
        RpcLimits limits;
        limits.states = states;
        Rpc rpc(7742, now, nullptr, limits);
        StateLock lock;
        rpc.lock = &lock;
        Header head{};
        head.number = 1, head.limit = 30'000'000;
        CHECK(rpc.add({head, 0, {}, {}, {}}));
        const std::string wanted[] = {rpc.answer(requests[0]), rpc.answer(requests[1])};
        for (size_t i : {0, 1}) CHECK(integer(json::parse(wanted[i]).at("result")) == (4 - i) * count * (count + 1) / 2);
        std::atomic_bool done = false;
        std::atomic_size_t right = 0, gone = 0, wrong = 0;
        std::thread caller([&] {
            for (size_t i = 0; !done; ++i) {
                const auto answer = rpc.answer(requests[i % 2]);
                if (answer == wanted[i % 2]) ++right;
                else if (answer.find("4444") != answer.npos) ++gone;
                else ++wrong;
            }
        });
        bool all = true;
        for (unsigned char i = 1; i <= (states == 2 ? 10 : 60); ++i) {
            auto next = i % 3 ? first : Accounts{};
            for (auto& [address, account] : next) {
                ++account.nonce, account.code = Data{0xfe, i};
                Slots(account.storage).each([&](const Hash& slot, const Hash&) { account.storage[slot][0] = i; });
            }
            auto changed = undo(now, next);
            std::this_thread::sleep_for(std::chrono::microseconds(100 * (i % 7)));
            std::lock_guard change(lock);
            now = std::move(next);
            head.parent = head.hash;
            head.hash = keccak(head.hash);
            ++head.number;
            all &= rpc.add({head, 0, {}, {}, {}, std::move(changed)});
        }
        done = true;
        caller.join();
        CHECK(all && !wrong && (states == 2 ? gone > 0 : right > 0 && !gone));
    }
    return 0;
}

int main(int argc, char** argv) {
    if (argc != 2) return 1;
    if (calls() || calls_between_blocks()) return 1;
    const std::string base = argv[1];
    std::ifstream genesis_file(base + "-genesis.json"), rows(base + ".txt"), again(base + ".txt");
    const auto genesis = json::parse(genesis_file).as_object();
    std::string head;
    for (std::string line, tag, hash; std::getline(again, line);)
        if (std::istringstream row(line); row >> tag >> hash && tag == "block") head = hash;

    ReplayVM vm(genesis);
    const auto chain = vm.chain_id;
    const auto zero = block_zero(genesis).value();
    const auto first = decode_header(zero).value();
    Pool pool(chain, {first.limit});
    Rpc rpc(chain, vm.accounts, &pool);
    size_t published = 0, sent = 0, logs = 0, waiting = 0;
    rpc.publish = [&](Bytes) { ++published; };
    auto hex = [](Bytes bytes) {
        std::ostringstream out;
        out << "0x" << std::hex << std::setfill('0');
        for (auto b : bytes) out << std::setw(2) << int(b);
        return out.str();
    };
    if (!rpc.add({first, zero.size(), {}, {}, {}})) return 1;
    std::vector<uint64_t> used{0};
    std::vector<RpcBlock> added;
    std::vector<Accounts> states{vm.accounts}; // After each height.
    auto visit = [&](const Header& h, const Header* child, std::span<const Data> raw, std::span<const Reward> paid) {
        // Before the block, its transactions are valid for the pool.
        for (const auto& tx : raw) {
            const auto id = json::value(hex(keccak(tx)));
            const auto answer = ask(rpc, "eth_sendRawTransaction", quoted(json::value(hex(tx))));
            if (const auto* taken = answer.as_object().if_contains("result")) {
                if (*taken != id || !result(rpc, "eth_getTransactionByHash", quoted(id)).at("blockHash").is_null() ||
                    !result(rpc, "eth_getTransactionReceipt", quoted(id)).is_null()) return false;
                ++sent;
            }
        }
        // The pool lists each of its transactions once.
        const auto status = result(rpc, "txpool_status"), content = result(rpc, "txpool_content");
        size_t listed = 0;
        for (const std::string kind : {"pending", "queued"}) {
            const auto before = listed;
            for (const auto& [sender, own] : content.at(kind).as_object())
                for (const auto& [nonce, tx] : own.as_object()) {
                    if (tx.at("from") != sender || integer(tx.at("nonce")) != std::stoull(std::string(nonce)) ||
                        tx != result(rpc, "eth_getTransactionByHash", quoted(tx.at("hash")))) return false;
                    ++listed;
                }
            if (listed - before != integer(status.at(kind))) return false;
        }
        if (listed != pool.size()) return false;
        waiting += listed;
        auto done = execute_block(vm.accounts, vm.state, h, chain, {}, raw, paid, child);
        if (!done) return false;
        for (const auto& receipt : done->receipts) logs += receipt.logs.size();
        used.push_back(done->used);
        added.push_back({h, 0, {raw.begin(), raw.end()}, {paid.begin(), paid.end()}, done->receipts, undo(states.back(), vm.accounts)});
        states.push_back(vm.accounts);
        std::vector<std::pair<Address, SenderState>> changed;
        for (const auto& [address, old] : *added.back().undo) {
            const auto it = vm.accounts.find(address);
            changed.push_back({address, it == vm.accounts.end() ? SenderState{} : SenderState{it->second.nonce, it->second.balance, !it->second.code.empty()}});
        }
        pool.advance(changed);
        return rpc.add(added.back());
    };
    CHECK(verify_recording(genesis, rows, unhex("0x" + head), visit));
    CHECK(sent > 10 && published == sent && logs > 0 && waiting >= sent);
    CHECK(!rpc.add(added.front())); // Not a child of the newest block.

    // Each trace agrees with the transaction and its receipt, and a block has those of its transactions.
    {
        const std::string tracer = R"({"tracer":"callTracer"})";
        size_t traced = 0, made = 0;
        for (const auto& block : added) {
            const auto id = json::value(hex(block.header.hash));
            const auto all = result(rpc, "debug_traceBlockByHash", "[" + json::serialize(id) + "," + tracer + "]").as_array();
            CHECK(all.size() == block.transactions.size());
            for (size_t i = 0; i < all.size(); ++i) {
                const auto hash = json::value(hex(keccak(block.transactions[i])));
                const auto one = result(rpc, "debug_traceTransaction", "[" + json::serialize(hash) + "," + tracer + "]");
                const auto tx = result(rpc, "eth_getTransactionByHash", quoted(hash)), receipt = result(rpc, "eth_getTransactionReceipt", quoted(hash));
                CHECK(all[i] == json::value({{"txHash", hash}, {"result", one}}));
                const auto& frame = one.as_object();
                CHECK(frame.at("from") == tx.at("from") && frame.at("value") == tx.at("value") && frame.at("input") == tx.at("input"));
                CHECK(frame.at("gas") == tx.at("gas") && frame.at("gasUsed") == receipt.at("gasUsed"));
                const bool good = receipt.at("status") == "0x1", create = tx.at("to").is_null();
                CHECK(frame.contains("error") == !good && frame.at("type") == (create ? "CREATE" : "CALL"));
                if (good) CHECK(frame.at("to") == (create ? receipt.at("contractAddress") : tx.at("to")));
                if (good && create) CHECK(frame.at("output") == result(rpc, "eth_getCode", "[" + json::serialize(frame.at("to")) + "," + json::serialize(receipt.at("blockNumber")) + "]"));
                ++traced, made += create;
            }
        }
        std::cout << traced << " traces, " << made << " of creations\n";
        CHECK(traced > 100 && made);
        CHECK(code(rpc, "debug_traceBlockByNumber", "[\"0x0\"," + tracer + "]") == -32000);
        CHECK(code(rpc, "debug_traceBlockByNumber", "[\"0xffff\"," + tracer + "]") == -32000);
        CHECK(code(rpc, "debug_traceBlockByNumber", R"(["0x1"])") == -32602 && code(rpc, "debug_traceBlockByNumber", R"(["0x1",{"tracer":"prestateTracer"}])") == -32602);
        CHECK(code(rpc, "debug_traceBlockByNumber", R"(["0x1",{"tracer":"callTracer","tracerConfig":{"withLog":true}}])") == -32602);
        CHECK(code(rpc, "debug_traceTransaction", "[\"0x" + std::string(64, '1') + "\"," + tracer + "]") == -32000);
    }

    // Blocks may be added while another is traced. Each of them changes all accounts.
    for (const size_t kept : {128, 2}) for (const auto& block : added) {
        if (block.transactions.size() < 3 || block.header.number < 2) continue;
        const auto request = R"({"id":1,"method":"debug_traceBlockByHash","params":[)" + json::serialize(json::value(hex(block.header.hash))) +
                             R"(,{"tracer":"callTracer"}]})";
        const auto wanted = rpc.answer(request);
        auto now = states[block.header.number];
        RpcLimits limits;
        limits.states = kept;
        Rpc live(chain, now, nullptr, limits);
        StateLock turn;
        live.lock = &turn;
        auto newest = added[block.header.number - 2].header;
        CHECK(live.add({newest, 0, {}, {}, {}}) && live.add(block));
        newest = block.header;
        std::atomic_bool done = false, differs = false;
        std::atomic_size_t rounds = 0;
        std::thread caller([&] { for (; !done; ++rounds) {
            const auto answer = live.answer(request);
            if (answer != wanted && (kept == 128 || answer.find("4444") == answer.npos)) differs = true;
        } });
        bool all = true;
        for (unsigned char i = 1; i <= 30; ++i) {
            for (const auto before = rounds.load(); rounds == before;) std::this_thread::yield();
            std::this_thread::sleep_for(std::chrono::microseconds(10 * i)); // At another point of the trace each time.
            std::lock_guard change(turn);
            const auto before = now;
            for (auto& [address, account] : now) ++account.nonce, account.code = Data{0xfe, i};
            newest.parent = newest.hash;
            newest.hash = keccak(newest.hash);
            ++newest.number;
            all &= live.add({newest, 0, {}, {}, {}, undo(before, now)});
        }
        done = true;
        caller.join();
        CHECK(all && !differs);
    }

    // The state after each kept block is what it was then, for all accounts and slots of any time.
    {
        std::map<Address, std::set<Hash>> known;
        for (const auto& state : states)
            for (const auto& [address, account] : state) {
                auto& slots = known[address];
                account.storage.each([&](const Hash& slot, const Hash&) { slots.insert(slot); });
            }
        size_t differ = 0;
        for (size_t height = 0; height < states.size(); ++height) {
            const auto at = "\"0x" + [&] { std::ostringstream out; out << std::hex << height; return out.str(); }() + "\"]";
            for (const auto& [address, slots] : known) {
                static const Account none;
                const auto find = [&](const Accounts& state) -> const Account& {
                    const auto it = state.find(address);
                    return it == state.end() ? none : it->second;
                };
                const auto &then = find(states[height]), &now = find(states.back());
                const auto params = "[\"" + hex(address) + "\"," + at;
                CHECK(integer(result(rpc, "eth_getTransactionCount", params)) == then.nonce);
                CHECK(Fee(std::string(result(rpc, "eth_getBalance", params).as_string())) == then.balance);
                CHECK(result(rpc, "eth_getCode", params) == json::value(hex(then.code)));
                differ += then.nonce != now.nonce || then.balance != now.balance || then.code != now.code;
                for (const auto& slot : slots) {
                    const auto value = then.storage.get(slot);
                    CHECK(result(rpc, "eth_getStorageAt", "[\"" + hex(address) + "\",\"" + hex(slot) + "\"," + at) == json::value(hex(value)));
                }
            }
        }
        CHECK(differ > states.size());
        // Only the newest blocks keep what they changed, and a block that came without it hides the states before.
        RpcLimits short_past;
        short_past.states = 2;
        Rpc kept(chain, vm.accounts, nullptr, short_past), gap(chain, vm.accounts);
        CHECK(kept.add({first, zero.size(), {}, {}, {}}) && gap.add({first, zero.size(), {}, {}, {}}));
        for (const auto& block : added) {
            CHECK(kept.add(block));
            auto same = block;
            if (block.header.number + 1 == added.size()) same.undo.reset();
            CHECK(gap.add(std::move(same)));
        }
        for (size_t back = 0; back < 4; ++back) {
            std::ostringstream at;
            at << R"(["0x1111111111111111111111111111111111111111","0x)" << std::hex << added.size() - back << "\"]";
            CHECK(code(kept, "eth_getBalance", at.str()) == (back > 2 ? 4444 : 0));
            CHECK(code(gap, "eth_getBalance", at.str()) == (back > 1 ? 4444 : 0));
        }
    }

    size_t found = 0, rewarded = 0;
    for (const auto& block : added) {
        const auto id = json::value(hex(block.header.hash));
        const auto whole = result(rpc, "eth_getBlockByHash", "[" + json::serialize(id) + ",true]");
        CHECK(whole == result(rpc, "eth_getBlockByNumber", "[" + json::serialize(whole.at("number")) + ",true]"));
        CHECK(whole.at("hash") == id && whole.at("transactions").as_array().size() == block.transactions.size());
        // No index occurs twice in the chain, and the amounts are in gwei.
        const auto& paid = whole.at("withdrawals").as_array();
        CHECK(paid.size() == block.rewards.size());
        for (size_t i = 0; i < paid.size(); ++i) {
            CHECK(integer(paid[i].at("index")) == 2 * block.header.number + i && paid[i].at("validatorIndex") == "0x0");
            CHECK(paid[i].at("address") == json::value(hex(block.rewards[i].address)));
            CHECK(block.rewards[i].wei && Fee(integer(paid[i].at("amount"))) * 1'000'000'000 == block.rewards[i].wei);
        }
        rewarded += paid.size();
        for (const auto& [method, name] : {std::pair{"eth_getBlockTransactionCountByHash", id}, {"eth_getBlockTransactionCountByNumber", whole.at("number")}})
            CHECK(integer(result(rpc, method, quoted(name))) == block.transactions.size());
        const auto receipts = result(rpc, "eth_getBlockReceipts", quoted(id)).as_array();
        const auto range = json::serialize(json::object{{"blockHash", id}});
        auto in_block = result(rpc, "eth_getLogs", "[" + range + "]").as_array();
        found += in_block.size();
        json::array expected;
        for (size_t i = 0; i < block.transactions.size(); ++i) {
            const auto hash = json::value(hex(keccak(block.transactions[i])));
            const auto tx = result(rpc, "eth_getTransactionByHash", quoted(hash));
            CHECK(tx == whole.at("transactions").at(i) && tx.at("hash") == hash);
            CHECK(result(rpc, "eth_getRawTransactionByHash", quoted(hash)) == json::value(hex(block.transactions[i])));
            const auto receipt = result(rpc, "eth_getTransactionReceipt", quoted(hash));
            CHECK(receipt == receipts.at(i) && receipt.at("from") == tx.at("from"));
            CHECK(receipt.at("contractAddress").is_null() != tx.at("to").is_null());
            if (tx.at("to").is_null() && receipt.at("status") == "0x1")
                CHECK(result(rpc, "eth_getCode", quoted(receipt.at("contractAddress"))) != "0x");
            for (const auto& log : receipt.at("logs").as_array()) expected.push_back(log);
        }
        CHECK(in_block == expected);
        for (size_t i = 0; i < in_block.size(); ++i) CHECK(integer(in_block[i].at("logIndex")) == i);
    }
    CHECK(found == logs && rewarded == 2 * added.size());
    const auto all = result(rpc, "eth_getLogs", R"([{"fromBlock":"earliest"}])").as_array();
    CHECK(all.size() == logs && result(rpc, "eth_getLogs", "[{}]").as_array().size() <= logs);
    // Filters select what a scan of all logs selects.
    const auto& sample = all.back();
    auto count = [&](auto matches) { return size_t(std::ranges::count_if(all, matches)); };
    const auto address = json::serialize(sample.at("address")), topic = json::serialize(sample.at("topics").at(0));
    auto filtered = [&](const std::string& fields) {
        return result(rpc, "eth_getLogs", R"([{"fromBlock":"0x0",)" + fields + "}]").as_array().size();
    };
    CHECK(filtered(R"("address":)" + address) == count([&](auto& l) { return l.at("address") == sample.at("address"); }));
    const auto same = count([&](auto& l) { return !l.at("topics").as_array().empty() && l.at("topics").at(0) == sample.at("topics").at(0); });
    CHECK(filtered(R"("topics":[)" + topic + "]") == same && filtered(R"("topics":[[)" + topic + "," + topic + "]]") == same);
    CHECK(filtered(R"("topics":[null])") == count([](auto& l) { return !l.at("topics").as_array().empty(); }));
    CHECK(filtered(R"("address":"0x1111111111111111111111111111111111111111")") == 0);
    // The log searches of one request share one bound on what they look at, whether it matches or not.
    size_t looked = added.size() + 1 + logs;
    for (const auto& block : added) looked += block.receipts.size();
    for (size_t spare : {0, 1}) {
        RpcLimits bound;
        bound.searched = 2 * looked - spare;
        Rpc searched(chain, vm.accounts, nullptr, bound);
        CHECK(searched.add({first, zero.size(), {}, {}, {}}));
        for (const auto& block : added) CHECK(searched.add(block));
        const std::string call = R"({"id":1,"method":"eth_getLogs","params":[{"fromBlock":"0x0","address":"0x1111111111111111111111111111111111111111"}]})";
        for (int again = 0; again < 2; ++again) { // Each request starts anew.
            const auto both = json::parse(searched.answer("[" + call + "," + call + "]")).as_array();
            CHECK(both[0].as_object().contains("result") && both[1].as_object().contains("result") == !spare);
        }
    }
    CHECK(code(rpc, "eth_getLogs", R"([{"blockHash":)" + json::serialize(sample.at("blockHash")) + R"(,"toBlock":"0x1"}])") == -32602);
    CHECK(result(rpc, "eth_getBlockByNumber", R"(["0xffff",false])").is_null());
    CHECK(code(rpc, "eth_getBlockByNumber", quoted(sample.at("blockHash"))) == -32602);

    // A filter gives the logs of each block after it was made once, whatever the block it names first.
    {
        RpcLimits two;
        two.filters = 2;
        Rpc live(chain, vm.accounts, nullptr, two);
        CHECK(live.add({first, zero.size(), {}, {}, {}}));
        const size_t half = added.size() / 2;
        std::string every;
        auto changes = [&](const std::string& id) { return result(live, "eth_getFilterChanges", quoted(json::value(id))).as_array(); };
        json::array seen;
        auto take = [](json::array& to, const json::array& from) { to.insert(to.end(), from.begin(), from.end()); };
        for (size_t i = 0; i < added.size(); ++i) {
            if (i == half) {
                every = result(live, "eth_newFilter", R"([{"fromBlock":"0x0"}])").as_string();
                CHECK(changes(every).empty());
                CHECK(code(live, "eth_getFilterChanges", R"(["0x1"])") == -32000);
            }
            if (i > half && i % 3 == 0) take(seen, changes(every));
            CHECK(live.add(added[i]));
        }
        take(seen, changes(every));
        CHECK(changes(every).empty());
        json::array later;
        for (const auto& log : all) if (integer(log.at("blockNumber")) > half) later.push_back(log);
        CHECK(seen == later && !later.empty() && later.size() < all.size());

        // The filter that was asked last stays when there are too many. Ids do not repeat.
        const auto second = result(live, "eth_newFilter", "[{}]"), kept = json::value(every);
        CHECK(second != kept && changes(every).empty());
        const auto third = result(live, "eth_newFilter", "[{}]");
        CHECK(code(live, "eth_getFilterChanges", quoted(second)) == -32000 && changes(every).empty());
        CHECK(result(live, "eth_uninstallFilter", quoted(kept)) == true && result(live, "eth_uninstallFilter", quoted(kept)) == false);
        CHECK(code(live, "eth_getFilterChanges", quoted(kept)) == -32000 && result(live, "eth_getFilterChanges", quoted(third)).as_array().empty());
        CHECK(code(live, "eth_newFilter", R"([{"blockHash":)" + json::serialize(sample.at("blockHash")) + "}]") == -32602);
        CHECK(code(live, "eth_newFilter", R"([{"address":"0x12"}])") == -32602 && code(live, "eth_newFilter") == -32602);
        CHECK(code(live, "eth_getFilterChanges", "[5]") == -32602);

        // Address, topics and the last block count. A filter behind the kept blocks says so.
        const auto at = integer(sample.at("blockNumber"));
        std::ostringstream end;
        end << "0x" << std::hex << at - 1;
        RpcLimits recent;
        recent.blocks = 3;
        Rpc again(chain, vm.accounts, nullptr, recent);
        CHECK(again.add({first, zero.size(), {}, {}, {}}));
        auto filter = [&](const std::string& fields) { return result(again, "eth_newFilter", "[{" + fields + "}]"); };
        const auto one = filter(R"("address":)" + address + R"(,"topics":[)" + topic + "]"),
                   ended = filter(R"("toBlock":")" + end.str() + "\""), old = filter("");
        json::array seen_one, seen_ended, wanted, before;
        for (const auto& block : added) {
            CHECK(again.add(block));
            take(seen_one, result(again, "eth_getFilterChanges", quoted(one)).as_array());
            take(seen_ended, result(again, "eth_getFilterChanges", quoted(ended)).as_array());
        }
        for (const auto& log : all) {
            if (log.at("address") == sample.at("address") && !log.at("topics").as_array().empty() &&
                log.at("topics").at(0) == sample.at("topics").at(0)) wanted.push_back(log);
            if (integer(log.at("blockNumber")) < at) before.push_back(log);
        }
        CHECK(seen_one == wanted && !wanted.empty() && seen_ended == before && !before.empty());
        CHECK(code(again, "eth_getFilterChanges", quoted(old)) == 4444);
    }

    // A session is told of each block after its subscription once, in order, with the block's own hash.
    {
        RpcLimits few;
        few.blocks = 3;
        few.subscriptions = 3;
        Rpc live(chain, vm.accounts, nullptr, few);
        CHECK(live.add({first, zero.size(), {}, {}, {}}));
        RpcSession session(live), other(live), late(live);
        auto call = [](RpcSession& at, const std::string& method, const std::string& params) {
            return json::parse(at.answer(R"({"id":1,"method":")" + method + R"(","params":)" + params + "}")).as_object();
        };
        const auto heads = call(session, "eth_subscribe", R"(["newHeads"])").at("result"),
                   every = call(session, "eth_subscribe", R"(["logs"])").at("result"),
                   one = call(session, "eth_subscribe", R"(["logs",{"address":)" + address + R"(,"topics":[)" + topic + "]}]").at("result");
        CHECK(heads != every && every != one && call(late, "eth_subscribe", R"(["newHeads"])").contains("result"));
        CHECK(call(session, "eth_subscribe", R"(["newHeads"])").at("error").at("code") == -32000);
        CHECK(call(other, "eth_subscribe", R"(["syncing"])").at("error").at("code") == -32602);
        CHECK(call(other, "eth_subscribe", R"(["logs",{"address":"0x12"}])").at("error").at("code") == -32602);
        CHECK(call(other, "eth_unsubscribe", quoted(heads)).at("result") == false); // Belongs to the other session.
        CHECK(code(live, "eth_subscribe", R"(["newHeads"])") == -32601 && session.news().empty());
        std::map<std::string, json::array> told;
        for (size_t i = 0; i < added.size(); ++i) {
            CHECK(live.add(added[i]));
            if (i % 2 == 0 && i + 1 < added.size()) continue; // Two blocks at once.
            for (auto news = session.news(); !news.empty(); news = session.news())
                for (const auto& text : news) {
                    const auto message = json::parse(text).as_object();
                    CHECK(message.at("jsonrpc") == "2.0" && message.at("method") == "eth_subscription" && !message.contains("id"));
                    told[std::string(message.at("params").at("subscription").as_string())].push_back(message.at("params").at("result"));
                }
        }
        const auto& blocks = told[std::string(heads.as_string())];
        CHECK(blocks.size() == added.size());
        for (size_t i = 0; i < added.size(); ++i) {
            const auto block = result(rpc, "eth_getBlockByNumber", R"([")" + std::string(blocks[i].at("number").as_string()) + R"(",false])");
            CHECK(blocks[i].at("hash") == json::value(hex(added[i].header.hash)) && !blocks[i].as_object().contains("transactions"));
            for (const auto& [name, value] : blocks[i].as_object()) CHECK(block.at(name) == value);
        }
        json::array wanted;
        for (const auto& log : all)
            if (log.at("address") == sample.at("address") && !log.at("topics").as_array().empty() && log.at("topics").at(0) == sample.at("topics").at(0))
                wanted.push_back(log);
        CHECK(told[std::string(every.as_string())] == all && told[std::string(one.as_string())] == wanted && !wanted.empty());
        bool behind = false;
        try { late.news(); } catch (const std::exception&) { behind = true; }
        CHECK(behind);

        // Many logs come in parts, none twice and none lost.
        Rpc large(chain, vm.accounts);
        CHECK(large.add({first, zero.size(), {}, {}, {}}));
        RpcSession parts(large);
        CHECK(call(parts, "eth_subscribe", R"(["logs"])").contains("result"));
        auto block = added.front();
        block.transactions = {Data{1}, Data{2}};
        block.receipts.assign(2, {true, 1, {}});
        for (int i = 0; i < 100; ++i) block.receipts[i % 2].logs.push_back({{}, {}, Data(32'768, 1)});
        CHECK(large.add(std::move(block)));
        size_t next = 0, rounds = 0;
        for (auto news = parts.news(); !news.empty(); news = parts.news(), ++rounds) {
            size_t bytes = 0;
            for (const auto& text : news) {
                CHECK(integer(json::parse(text).at("params").at("result").at("logIndex")) == next++);
                bytes += text.size();
            }
            CHECK(bytes < 2 << 20);
        }
        CHECK(next == 100 && rounds > 3);
        CHECK(call(session, "eth_unsubscribe", quoted(heads)).at("result") == true && call(session, "eth_unsubscribe", quoted(heads)).at("result") == false);
    }

    // The fees are those of the headers, and the tips those that were paid.
    const auto fees = result(rpc, "eth_feeHistory", R"(["0x400","latest",[0,50.5,100]])").as_object();
    CHECK(fees.at("oldestBlock") == "0x0" && fees.at("baseFeePerGas").as_array().size() == added.size() + 2);
    CHECK(fees.at("gasUsedRatio").as_array().size() == added.size() + 1 && fees.at("reward").as_array().size() == added.size() + 1);
    for (const auto& block : added) {
        const auto n = block.header.number;
        CHECK(integer(fees.at("baseFeePerGas").at(n)) == block.header.fee);
        CHECK(fees.at("gasUsedRatio").at(n).to_number<double>() == double(block.header.used) / double(block.header.limit));
        std::vector<uint64_t> tips;
        const auto receipts = result(rpc, "eth_getBlockReceipts", quoted(json::value(hex(block.header.hash))));
        for (const auto& receipt : receipts.as_array())
            tips.push_back(integer(receipt.at("effectiveGasPrice")) - uint64_t(block.header.fee));
        std::ranges::sort(tips);
        const auto& paid = fees.at("reward").at(n).as_array();
        CHECK(paid.size() == 3 && integer(paid[0]) == (tips.empty() ? 0 : tips.front()));
        CHECK(integer(paid[2]) == (tips.empty() ? 0 : tips.back()) && integer(paid[0]) <= integer(paid[1]) && integer(paid[1]) <= integer(paid[2]));
    }
    const auto some = result(rpc, "eth_feeHistory", R"([2,"0x5",[]])").as_object();
    CHECK(some.at("oldestBlock") == "0x4" && some.at("baseFeePerGas").as_array().size() == 3 && !some.contains("reward"));
    CHECK(some.at("baseFeePerGas").at(2) == fees.at("baseFeePerGas").at(6));
    for (auto wrong : {R"([2,"latest",[50,10]])", R"([2,"latest",[101]])", R"([2,"latest",["1"]])", R"([-1,"latest"])", R"([2,"latest",5])"})
        CHECK(code(rpc, "eth_feeHistory", wrong) == -32602);

    // Refusals say what is wrong.
    auto refusal = [&](Rpc& at, const Data& raw) {
        return std::string(ask(at, "eth_sendRawTransaction", quoted(json::value(hex(raw)))).at("error").at("message").as_string());
    };
    Pool elsewhere(chain + 1, {first.limit});
    Rpc other(chain + 1, vm.accounts, &elsewhere);
    CHECK(other.add({first, zero.size(), {}, {}, {}}));
    std::set<int> kinds;
    for (const auto& block : added)
        for (const auto& raw : block.transactions) {
            const auto tx = decode_transaction(raw, chain, UINT32_MAX).value();
            if (!tx.chain) continue;
            kinds.insert(tx.type);
            CHECK(refusal(other, raw) == "invalid chain id");
        }
    CHECK(kinds.contains(2) && kinds.contains(4) && refusal(rpc, Data{2, 0xc0}) == "invalid transaction");
    Data fields;
    for (uint64_t value : {chain, uint64_t(0), uint64_t(1), uint64_t(2'000'000'000), uint64_t(10'000)}) append(fields, rlp(value));
    for (const auto& part : {rlp(Data(20, 7)), rlp(0), rlp(Data{}), Data{0xc0}, rlp(0), rlp(Data(32, 1)), rlp(Data(32, 1))}) append(fields, part);
    Data low{2};
    append(low, list(fields));
    CHECK(refusal(rpc, low) == "intrinsic gas too low");
    auto legacy = [&](uint64_t v) {
        Data fields;
        for (uint64_t value : {0, 2'000'000'000, 10'000}) append(fields, rlp(value));
        for (const auto& part : {rlp(Data(20, 7)), rlp(0), rlp(Data{}), rlp(v), rlp(Data(32, 1)), rlp(Data(32, 1))}) append(fields, part);
        return list(fields);
    };
    CHECK(refusal(rpc, legacy(chain * 2 + 36)) == "intrinsic gas too low" && refusal(rpc, legacy(chain * 2 + 37)) == "invalid chain id");
    CHECK(refusal(rpc, legacy(27)) == "transaction names no chain" && refusal(rpc, legacy(29)) == "invalid transaction");

    // The oldest blocks leave when all take too much memory, but the newest one stays.
    {
        auto oldest = [&](RpcLimits limits) {
            Rpc bounded(chain, vm.accounts, nullptr, limits);
            for (const auto& block : added) if (!bounded.add(block)) return uint64_t(0);
            uint64_t height = 1;
            for (;; ++height) {
                std::ostringstream at;
                at << "[\"0x" << std::hex << height << "\",false]";
                if (code(bounded, "eth_getBlockByNumber", at.str()) != 4444) break;
            }
            return height;
        };
        RpcLimits half, none, all_states;
        half.memory = 60'000;
        none.memory = 0;
        all_states.states = all_states.blocks;
        CHECK(oldest({}) == 1 && oldest(all_states) == 1 && oldest(none) == added.size());
        const auto some = oldest(half);
        CHECK(some > 1 && some < added.size());
        half.states = 0; // Without undo data, more blocks fit.
        CHECK(oldest(half) < some);
    }

    // Blocks leave together with their transactions.
    RpcLimits few;
    few.blocks = 2;
    Rpc recent(chain, vm.accounts, nullptr, few);
    size_t last = 0;
    for (const auto& block : added) {
        CHECK(recent.add(block));
        if (!block.transactions.empty()) last = block.header.number;
    }
    CHECK(code(recent, "eth_getBlockByNumber", R"(["0x1",false])") == 4444);
    CHECK(result(recent, "eth_getBlockByHash", "[" + json::serialize(json::value(hex(added[0].header.hash))) + ",false]").is_null());
    for (const auto& block : added)
        for (const auto& tx : block.transactions)
            CHECK(result(recent, "eth_getTransactionReceipt", quoted(json::value(hex(keccak(tx))))).is_null() ==
                  (block.header.number + 2 <= added.size()));
    CHECK(last);
    std::cout << added.size() << " blocks, " << sent << " transactions sent, " << logs << " logs\n";
}
