#include "seal.hpp"
#include <algorithm>
#include <boost/json.hpp>
#include <filesystem>
#include <fstream>
#include <iostream>

using namespace n42;
int main(int argc, char** argv) {
    if (argc != 2) return 1;
    std::ifstream file(argv[1]);
    std::ifstream config(std::filesystem::path(argv[1]).parent_path() / "genesis/unbound.json");
    const auto genesis = boost::json::parse(config);
    const auto& committee = genesis.at("config").at("hotstuff").at("validators").as_array();
    std::vector<codec::Data> keys;
    for (const auto& v : committee) keys.push_back(codec::unhex(v.at("blsKey").as_string()));
    codec::Hash genesis_hash{};
    unsigned good = 0, bad = 0, future = 0, vote = 0;
    for (std::string rule, name, hash, seal, hex; file >> rule >> name >> hash >> seal >> hex;) {
        if (rule != "valid" && rule != "B2" && name != "timestamp-beyond-floor(now)+2" &&
            name != "QC-in-the-vote-domain") continue;
        auto h = decode_header(codec::unhex("0x" + hex));
        if (!h) return 1;
        if (name == "genesis") {
            genesis_hash = h->hash;
        } else if (rule == "B2") {
            if (h->view != 2 || verify_seal(*h, keys.at(2))) return 1;
            ++bad;
        } else if (rule == "B4") {
            if (live_time_ok(h->time, 1795564813) || !live_time_ok(h->time, 1795564814)) return 1;
            ++future;
        } else if (name == "QC-in-the-vote-domain") {
            if (!h->qc || verify_commit_qc(*h, keys, 1144, genesis_hash)) return 1;
            ++vote;
        } else {
            if (!std::ranges::equal(h->seal_hash, codec::unhex("0x" + seal)) ||
                !verify_seal(*h, keys.at(h->view))) return 1;
            if (h->number == 2 && (!verify_commit_qc(*h, keys, 1144, genesis_hash) ||
                                   verify_commit_qc(*h, keys, 1145, genesis_hash))) return 1;
            if (!verify_seal(*h, keys.at(h->view)) || verify_seal(*h, keys.at(0))) return 1;
            h->seal_hash[0] ^= 1;
            if (verify_seal(*h, keys.at(h->view))) return 1;
            h->seal_hash[0] ^= 1;
            h->extra.back() ^= 1;
            if (verify_seal(*h, keys.at(h->view))) return 1;
            ++good;
        }
    }
    codec::Hash block{0xab};
    const auto text = "0xab" + std::string(62, '0');
    for (auto [phase, want] : {std::pair{VotePhase::proposal, "kind=proposal view=9 block=" + text},
                               {VotePhase::prepare, "kind=vote view=9 block=" + text},
                               {VotePhase::commit, "kind=commit_vote view=9 block=" + text},
                               {VotePhase::timeout, "kind=timeout view=9 block=none"},
                               {VotePhase::new_view, "kind=new_view view=9 block=none"}})
        if (describe_signature(vote_message(phase, 7742, {}, 9, block)) != want) return 1;
    if (describe_signature(block) != "kind=seal hash=" + text || describe_signature(codec::Data(60)) != "kind=unknown") return 1;
    std::cout << good << " seals verified, " << bad << " rejected, " << future << " future, "
              << vote << " wrong domain\n";
    return good != 2 || bad != 2 || future != 1 || vote != 1 || !live_time_ok(UINT64_MAX, UINT64_MAX - 1);
}
