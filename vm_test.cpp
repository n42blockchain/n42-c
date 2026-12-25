#include <evmc/mocked_host.hpp>
#include <evmone/evmone.h>
#include <iostream>
#include <string_view>

int main() {
    static_assert(EVMC_ABI_VERSION == 19);
    evmc::VM vm{evmc_create_evmone()};
    if (!vm || !vm.is_abi_compatible() || std::string_view(vm.version()) != "0.26.0") return 1;
    evmc::MockedHost host;
    host.tx_context.block_slot_number = 42;
    evmc_message msg{};
    msg.gas = msg.state_gas = 200000;

    // SLOTNUM, PUSH0, MSTORE, PUSH1 32, PUSH0, RETURN.
    constexpr uint8_t slot[] = {0x4b, 0x5f, 0x52, 0x60, 0x20, 0x5f, 0xf3};
    auto result = vm.execute(host, EVMC_AMSTERDAM, msg, slot, sizeof(slot));
    if (result.status_code != EVMC_SUCCESS || result.output_size != 32 ||
        result.output_data[31] != 42) return 1;
    if (vm.execute(host, EVMC_OSAKA, msg, slot, sizeof(slot)).status_code != EVMC_UNDEFINED_INSTRUCTION)
        return 1;

    // Write 1 into a new, cold slot. EIP-8037 charges 64 state bytes.
    constexpr uint8_t store[] = {0x60, 0x01, 0x5f, 0x55, 0x00};
    auto write = vm.execute(host, EVMC_AMSTERDAM, msg, store, sizeof(store));
    if (write.status_code != EVMC_SUCCESS || msg.state_gas - write.state_gas.left != 64 * 1530 ||
        msg.gas - write.gas_left != 12105 || host.get_storage({}, {}).bytes[31] != 1) return 1;
    std::cout << "evmone " << vm.version() << " Amsterdam SLOTNUM and SSTORE passed\n";
}
