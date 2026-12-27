#include "trace.hpp"
#include "vm.hpp"
#include "world.hpp"
#include <iostream>
#include <test/state/state.hpp>

using namespace n42;
using namespace n42::codec;
namespace json = boost::json;
namespace vmstate = evmone::state;

#define CHECK(x) do { if (!(x)) { std::cerr << "Failed line " << __LINE__ << '\n'; return 1; } } while (0)

static const std::string prefix(38, 'a');
static Address at(unsigned char n) {
    Address a{};
    a.fill(0xaa);
    a.back() = n;
    return a;
}

static vmstate::TransactionReceipt run(evmc_vm* raw, const Accounts& accounts, unsigned char to) {
    Header head{};
    head.number = 1;
    head.limit = 30'000'000;
    const WorldView view(accounts, head);
    const auto block = block_info(head, 7742);
    vmstate::Transaction tx{};
    tx.type = vmstate::Transaction::Type::eip1559;
    tx.sender = std::bit_cast<evmc::address>(at(0));
    tx.to = std::bit_cast<evmc::address>(at(to));
    tx.chain_id = 7742;
    tx.gas_limit = 10'000'000;
    const auto props = std::get<vmstate::TransactionProperties>(
        vmstate::validate_transaction(view, block, tx, EVMC_AMSTERDAM, head.limit, head.limit, 0));
    evmc::VM vm{raw};
    return vmstate::transition(view, block, view, tx, EVMC_AMSTERDAM, vm, props);
}

// A call of `n` with the first bytes of memory as input. The value is left out for the kinds that take none.
static std::string call(const std::string& op, const std::string& n, const std::string& value = "", const std::string& input = "00") {
    return "6000600060" + input + "6000" + value + "73" + prefix + n + "61ffff" + op + "50";
}
static json::value name(const std::string& n) { return json::value("0x" + prefix + n); }

int main() {
    Accounts accounts;
    accounts[at(0)].balance = Fee(1) << 80;
    auto put = [&](unsigned char n, const std::string& code, unsigned balance = 0) {
        accounts[at(n)].code = unhex("0x" + code);
        accounts[at(n)].balance = balance;
    };
    const auto no = "08c379a0" + std::string(62, '0') + "20" + std::string(63, '0') + "26e6f" + std::string(60, '0');
    put(1, "602a60005260206000f3");                // Returns 42.
    put(2, "6064600c60003960646000fd" + no);       // Reverts with Error("no").
    put(3, "600160005500");                        // Writes.
    put(4, "73" + prefix + "00ff", 9);             // Destroys itself.
    put(5, "5b600056");                            // Runs until the gas ends.
    put(6, call("f1", "01", "6000") + "00");
    put(0x10, call("f1", "02", "6007") + call("fa", "03") + call("f4", "01") + call("f2", "01", "6003") + call("f1", "04", "6000") +
              call("f1", "05", "6000") + call("f1", "06", "6000") + "00", 100);
    // Creations of a contract with the code fe, and with an initcode that reverts.
    put(0x11, "6960fe60005360016000f3" "600052" "600a60166000f050" "60006000600a60166000f550" "6460006000fd" "600052" "6005601b6000f05000");
    // The identity precompile with the word 1234.
    put(0x12, "611234600052" "600060006002601e6000600461fffff15000");
    put(0x13, "6000600060006000600073" + prefix + "025af1503d600060003e3d6000fd"); // Passes the revert on.

    bool full = false, same = false;
    auto trace = [&](unsigned char to, size_t room = 1 << 20, bool nested = true) {
        json::object frame{{"type", "CALL"}, {"to", "0x"}};
        Tracer tracer(room, {.nested = nested});
        const auto receipt = run(&tracer, accounts, to), plain = run(create_vm(), accounts, to);
        full = tracer.full;
        same = receipt.status == plain.status && receipt.gas_used == plain.gas_used && receipt.logs.size() == plain.logs.size();
        tracer.finish(frame, receipt.status == EVMC_SUCCESS);
        return frame;
    };

    const auto kinds = trace(0x10);
    CHECK(same && !full && !kinds.contains("output") && !kinds.contains("error"));
    const auto& calls = kinds.at("calls").as_array();
    const char* types[] = {"CALL", "STATICCALL", "DELEGATECALL", "CALLCODE", "CALL", "CALL", "CALL"};
    const char* targets[] = {"02", "03", "01", "01", "04", "05", "06"};
    CHECK(calls.size() == 7);
    for (size_t i = 0; i < 7; ++i)
        CHECK(calls[i].at("type") == types[i] && calls[i].at("to") == name(targets[i]) && calls[i].at("from") == name("10") && calls[i].at("input") == "0x");
    const json::value word("0x" + std::string(62, '0') + "2a");
    CHECK(calls[0].at("error") == "execution reverted" && calls[0].at("revertReason") == "no" && calls[0].at("value") == "0x7" &&
          calls[0].at("output") == json::value("0x" + no));
    CHECK(calls[1].at("error") == "write protection" && !calls[1].as_object().contains("value") && !calls[1].as_object().contains("output"));
    CHECK(calls[2].at("output") == word && calls[2].at("value") == "0x0" && calls[3].at("output") == word && calls[3].at("value") == "0x3");
    const auto& gone = calls[4].at("calls").as_array();
    CHECK(gone.size() == 1 && gone[0].at("type") == "SELFDESTRUCT" && gone[0].at("from") == name("04") && gone[0].at("to") == name("00") && gone[0].at("value") == "0x9");
    CHECK(calls[5].at("error") == "out of gas" && calls[5].at("gas") == "0xffff" && calls[5].at("gasUsed") == "0xffff");
    const auto& inner = calls[6].at("calls").as_array();
    CHECK(inner.size() == 1 && inner[0].at("from") == name("06") && inner[0].at("to") == name("01") && inner[0].at("output") == word);

    const auto creations = trace(0x11);
    const auto& made = creations.at("calls").as_array();
    CHECK(same && !full && made.size() == 3 && made[0].at("type") == "CREATE" && made[1].at("type") == "CREATE2" && made[2].at("type") == "CREATE");
    for (int i : {0, 1}) CHECK(made[i].at("input") == "0x60fe60005360016000f3" && made[i].at("output") == "0xfe" && made[i].at("to").as_string().size() == 42);
    CHECK(made[0].at("to") != made[1].at("to") && made[2].at("error") == "execution reverted" && !made[2].as_object().contains("to"));

    const auto identity = trace(0x12);
    CHECK(same && identity.at("calls").at(0).at("input") == "0x1234" && identity.at("calls").at(0).at("output") == "0x1234");
    const auto passed = trace(0x13);
    CHECK(same && passed.at("error") == "execution reverted" && passed.at("revertReason") == "no" && passed.at("calls").at(0).at("revertReason") == "no");

    // Too little room ends the trace, not the transaction. Without the calls inside, the rest stays.
    trace(0x10, 1000);
    CHECK(same && full);
    CHECK(!trace(0x10, 1000, false).contains("calls") && same && !full);
    CHECK(trace(5).at("error") == "out of gas" && same);
}
