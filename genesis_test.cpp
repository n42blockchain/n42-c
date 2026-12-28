#include "genesis.hpp"
#include <boost/algorithm/hex.hpp>
#include <boost/json.hpp>
#include <filesystem>
#include <fstream>
#include <iostream>

static boost::json::value read(const std::filesystem::path& path) {
    std::ifstream file(path);
    return boost::json::parse(file);
}

int main(int argc, char** argv) {
    if (argc != 3) return 1;
    const std::filesystem::path dir(argv[1]);
    std::ifstream cases(dir / "digests.txt");
    int count = 0;
    for (std::string file, expected; cases >> file >> expected;) {
        auto digest = n42::config_digest(read(dir / file).at("config").as_object());
        if (!digest) return 1;
        std::string actual;
        boost::algorithm::hex_lower(*digest, std::back_inserter(actual));
        if (actual != expected) { std::cerr << file << ": " << actual << '\n'; return 1; }
        ++count;
    }
    if (count != 3) return 1;
    auto bad = read(dir / "genesis-mxa1.json");
    bad.at("config").at("hotstuff").at("validators").at(0).at("blsKey") = "0xc0" + std::string(94, '0');
    if (n42::config_digest(bad.at("config").as_object())) return 1;
    for (auto name : {
        "bound-blob_schedule_extra_key", "bound-case_variant_key", "bound-case_variant_key_alongside",
        "bound-int_double_zero", "bound-int_upper_hex_prefix", "bound-missing_blob_schedule",
        "bound-missing_osaka_time", "bound-number_literal_2_53", "plain-committee_pool_enabled",
        "plain-deferred_depth_2", "plain-json_number_reward", "plain-legacy_activation_field",
        "plain-legacy_alt_sig_tx", "plain-legacy_deferred_execution_time", "plain-legacy_eof_time",
        "plain-legacy_field_period", "plain-legacy_frame_blocks", "plain-legacy_rotate_on_timeout_view",
        "plain-max_timeout_below_base", "plain-missing_amsterdam_time", "plain-missing_deferred_depth",
        "plain-missing_epoch_length", "plain-missing_mandatory_field", "plain-missing_max_block_bytes",
        "plain-missing_state_scheme", "plain-nonzero_fork", "plain-profile_2",
        "plain-profile_string", "plain-reward_not_whole_gwei", "plain-reward_over_u64_gwei",
        "plain-three_validators", "plain-unknown_config_key", "plain-unknown_key",
        "plain-unknown_validator_key", "plain-zero_epoch_length", "plain-zero_faucet",
        "plain-zero_leader_tenure"}) {
        auto genesis = read(dir / "refused" / (std::string(name) + ".json"));
        if (n42::config_digest(genesis.at("config").as_object())) {
            std::cerr << name << " accepted\n";
            return 1;
        }
        ++count;
    }
    // Falcon transactions change the version and add their first block at the end.
    auto shared = read(argv[2]);
    auto& config = shared.at("config").as_object();
    for (const auto& one : shared.at("good").as_array()) {
        const std::string literal(one.at("pqTxBlock").as_string());
        if (!literal.empty()) config["pqTxBlock"] = boost::json::parse(literal);
        const auto digest = n42::config_digest(config);
        std::string actual = "0x";
        if (digest) boost::algorithm::hex_lower(*digest, std::back_inserter(actual));
        if (actual != one.at("digest").as_string() || n42::falcon_from(config) != (literal.empty() ? UINT64_MAX : std::stoull(literal)))
            return std::cerr << "pqTxBlock " << literal << '\n', 1;
    }
    for (const auto& one : shared.at("refused").as_array()) {
        config["pqTxBlock"] = boost::json::parse(one.as_string());
        if (n42::config_digest(config)) return std::cerr << "pqTxBlock " << one << '\n', 1;
    }
    std::cout << count << " config vectors\n";
}
