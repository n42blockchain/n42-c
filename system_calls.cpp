#include "system_calls.hpp"
#include "vm_storage.hpp"
#include <evmone/evmone.h>
#include <algorithm>
#include <openssl/sha.h>

namespace n42 {
// Amsterdam SLOAD and SSTORE call access_storage before reading or writing.
// Load just the touched slots of the history and request contracts.
struct SystemHost : StorageHost {
    const Account& source;

    SystemHost(const Header& h, uint64_t chain, const Address& addr, const Account& account)
        : StorageHost(h, chain, addr, {}), source(account) {}

    evmc_access_status access_storage(const evmc::address& addr, const evmc::bytes32& key) noexcept override {
        if (addr == recipient && !accounts.at(addr).storage.contains(key)) {
            auto it = source.storage.find(std::bit_cast<codec::Hash>(key));
            if (it != source.storage.end())
                accounts.at(addr).storage.emplace(key, std::bit_cast<evmc::bytes32>(it->second));
        }
        return MockedHost::access_storage(addr, key);
    }
};

bool run_system_calls(Accounts& accounts, const Header& h, uint64_t chain,
                      codec::Hash* requests_hash) {
    evmc::VM vm{evmc_create_evmone()};
    if (!vm || !vm.is_abi_compatible()) return false;
    codec::Data hashes;
    auto call = [&](std::string_view hex, codec::Bytes data, unsigned char kind = 0) {
        Address address;
        auto bytes = codec::unhex(hex);
        if (bytes.size() != address.size()) return false;
        std::ranges::copy(bytes, address.begin());
        auto it = accounts.find(address);
        if (it == accounts.end() || it->second.code.empty()) return false;
        auto& account = it->second;
        SystemHost host(h, chain, address, account);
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
        if (result.status_code != EVMC_SUCCESS || !host.recorded_calls.empty() ||
            !host.recorded_logs.empty() || !host.recorded_selfdestructs.empty()) return false;
        if (result.output_size) {
            if (!kind || !requests_hash) return false;
            codec::Data request{kind};
            codec::append(request, {result.output_data, result.output_size});
            codec::Hash digest;
            if (!SHA256(request.data(), request.size(), digest.data())) return false;
            codec::append(hashes, digest);
        }
        host.save(account);
        return true;
    };
    // EIP-4788 and EIP-2935 precede the transactions. EIP-7002 and EIP-7251 follow.
    if (!requests_hash)
        return call("0x000f3df6d732807ef1319fb7b8bb8522d0beac02", h.evidence_root) &&
               call("0x0000f90827f1c53a10cb7a02335b175320002935", h.parent);
    if (!call("0x00000961ef480eb55e80d19ad83579a64c007002", {}, 1) ||
        !call("0x0000bbddc7ce488642fb579f8b00f3a590007251", {}, 2)) return false;
    return SHA256(hashes.data(), hashes.size(), requests_hash->data());
}
}
