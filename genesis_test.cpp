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
    // The time of Amsterdam is a part of the digest. n42-26's reference script gave these values.
    auto timed = read(dir / "genesis-mxa1.json").at("config").as_object();
    for (auto [literal, expected] : {
            std::pair{"0", "062330ca91e77245f8d629c1ceb3c7309bf2c765efe59a2a064aaf8156fca358"},
            {"1", "4e439edc43d6188bd62b8770628998ef910d6c76b3bf570125d70779eb107585"},
            {"1700000000", "d2eaa612b7521b264affd22ee2f51be912ac8b5be72801bc82dd15acd3854f2d"},
            {"9007199254740991", "4d54acb6c7e90039b8851287b304fbf0f05a5f9fe6e10011f056646e45e9e98c"}}) {
        timed["amsterdamTime"] = boost::json::parse(literal);
        std::string actual;
        if (const auto digest = n42::config_digest(timed)) boost::algorithm::hex_lower(*digest, std::back_inserter(actual));
        if (actual != expected || n42::fork_times(timed).amsterdam != std::stoull(literal)) return std::cerr << "amsterdamTime " << literal << '\n', 1;
    }
    for (auto literal : {"-1", "1.5", "1e3", "9007199254740992", "null", "\"1700000000\"", "\"0x1\"", "true"}) {
        timed["amsterdamTime"] = boost::json::parse(literal);
        if (n42::config_digest(timed)) return std::cerr << "amsterdamTime " << literal << '\n', 1;
    }
    // Osaka and the forks before it can begin at one time, which isn't after Amsterdam's.
    auto dated = timed;
    dated["amsterdamTime"] = 1700000000;
    auto begin = [&](uint64_t time) { for (auto key : {"shanghaiTime", "cancunTime", "pragueTime", "osakaTime"}) dated[key] = time; };
    for (auto [time, expected] : {std::pair{1600000000u, "ddb2192f60b019f25fe7ca8ab0f029f5b0c7d7e586f81a63588b0b5739048467"}, {1700000000u, "3c82c6aa750fdb157ae65d5d21a2430efef0f7cfcdd14d6a2e3b0a6f4cede548"}}) {
        begin(time);
        std::string actual;
        if (const auto digest = n42::config_digest(dated)) boost::algorithm::hex_lower(*digest, std::back_inserter(actual));
        if (actual != expected || n42::fork_times(dated).osaka != time) return std::cerr << "osakaTime " << time << '\n', 1;
    }
    begin(1700000001);
    if (n42::config_digest(dated)) return 1;
    for (auto key : {"shanghaiTime", "cancunTime", "pragueTime", "osakaTime"})
        for (uint64_t other : {0, 1599999999, 1600000001}) {
            begin(1600000000);
            dated[key] = other;
            if (n42::config_digest(dated)) return std::cerr << key << ' ' << other << '\n', 1;
        }
    timed["amsterdamTime"] = 1700000000;
    timed["glamsterdamTime"] = 1700000000;
    if (n42::config_digest(timed)) return 1;
    timed.erase("amsterdamTime");
    if (n42::config_digest(timed)) return 1;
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
