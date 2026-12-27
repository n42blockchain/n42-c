#include "eth_genesis.hpp"
#include "genesis.hpp"
#include "json_input.hpp"
#include <iostream>
#include <stdexcept>

using namespace n42;

int main() {
    const std::string good = R"({"config":{"chainId":1,"amsterdamTime":0,"bpo1Time":20,"blobSchedule":{)"
        R"("BPO1":{"target":10,"max":15,"baseFeeUpdateFraction":8346193},"amsterdam":{"target":"0x06","max":"0x09","baseFeeUpdateFraction":"0x4c6964"},)"
        R"("BPO9":{"target":1,"max":1,"baseFeeUpdateFraction":1}}},"gasLimit":"0x01c9c380","difficulty":"0x00","timestamp":"0x0a",)"
        R"("alloc":{"00000000000000000000000000000000000000aa":{"nonce":"0x01","balance":"0x0010","code":"0x00","storage":{"0x01":"0x00","0x02":"0x03"}}}})";
    auto accepts = [](const std::string& text) {
        try {
            read_eth_genesis(parse_genesis_json(text).value());
            return true;
        } catch (const std::invalid_argument&) {
            return false;
        }
    };
    auto with = [&](std::string_view part, std::string_view other) {
        auto text = good;
        return text.replace(text.find(part), part.size(), other);
    };
    const auto genesis = read_eth_genesis(parse_genesis_json(good).value());
    const auto& [address, account] = *genesis.accounts.begin();
    if (genesis.chain != 1 || genesis.header.time != 10 || genesis.header.limit != 30'000'000 || genesis.blobs.size() != 2 ||
        genesis.blobs[0].max != 9 || genesis.blobs[1].since != 20 || address.back() != 0xaa || account.nonce != 1 ||
        account.balance != 16 || account.code.size() != 1 || account.storage.size() != 1 || account.storage.begin()->second.back() != 3) return 1;
    // Another start, no proof of stake, no blob schedule at the start, or a value that does not fit.
    for (const auto& text : {with("\"amsterdamTime\":0,", ""), with("\"amsterdamTime\":0", "\"amsterdamTime\":11"), with("\"0x00\",\"time", "\"0x02\",\"time"),
                             with("\"amsterdam\":{", "\"prague\":{"), with("\"chainId\":1", "\"chainId\":\"0x10000000000000000\""),
                             with("\"0x02\":\"0x03\"", "\"0x02\":\"3\""), with("\"gasLimit\"", "\"limit\""), with("\"max\":15", "\"max\":9")})
        if (accepts(text)) return std::cerr << "accepted " << text << '\n', 1;
    // Neither program takes the genesis of the other's chain.
    for (std::string name : {"n42Profile", "hotstuff", "consensus"})
        if (accepts(with("\"chainId\"", "\"" + name + "\":1,\"chainId\""))) return 1;
    return config_digest(parse_genesis_json(good)->at("config").as_object()) ? 1 : 0;
}
