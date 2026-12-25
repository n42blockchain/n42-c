#include "system_calls.hpp"
#include "vm_storage.hpp"
#include <evmone/evmone.h>
#include <algorithm>

namespace n42 {
bool run_system_calls(Accounts& accounts, const Header& h, uint64_t chain,
                      const codec::Hash& evidence, bool before_transactions) {
    evmc::VM vm{evmc_create_evmone()};
    if (!vm || !vm.is_abi_compatible()) return false;
    auto call = [&](std::string_view hex, codec::Bytes data) {
        Address address;
        auto bytes = codec::unhex(hex);
        if (bytes.size() != address.size()) return false;
        std::ranges::copy(bytes, address.begin());
        auto it = accounts.find(address);
        if (it == accounts.end() || it->second.code.empty()) return false;
        auto& account = it->second;
        StorageHost host(h, chain, address, account);
        evmc_message msg{};
        std::ranges::fill(msg.sender.bytes, 0xff);
        msg.sender.bytes[19] = 0xfe;
        msg.recipient = msg.code_address = host.recipient;
        msg.gas = 30'000'000;
        msg.state_gas = 16 * 64 * 1530;
        msg.input_data = data.data();
        msg.input_size = data.size();
        host.tx_context.tx_origin = msg.sender;
        auto result = vm.execute(host, EVMC_AMSTERDAM, msg, account.code.data(), account.code.size());
        if (result.status_code != EVMC_SUCCESS || result.output_size || !host.recorded_calls.empty() ||
            !host.recorded_logs.empty() || !host.recorded_selfdestructs.empty()) return false;
        host.save(account);
        return true;
    };
    // EIP-4788 and EIP-2935 precede the transactions. EIP-7002 and EIP-7251 follow.
    if (before_transactions)
        return call("0x000f3df6d732807ef1319fb7b8bb8522d0beac02", evidence) &&
               call("0x0000f90827f1c53a10cb7a02335b175320002935", h.parent);
    return call("0x00000961ef480eb55e80d19ad83579a64c007002", {}) &&
           call("0x0000bbddc7ce488642fb579f8b00f3a590007251", {});
}
}
