#include "choice.hpp"
#include <algorithm>
#include <boost/algorithm/hex.hpp>
#include <boost/endian/conversion.hpp>
#include <openssl/sha.h>
#include <snappy.h>

namespace n42::cl {
MessageId gossip_id(std::string_view topic, Bytes data, bool valid_snappy) {
    Data input(12);
    input[0] = valid_snappy;
    boost::endian::store_little_u64(input.data() + 4, topic.size());
    input.insert(input.end(), topic.begin(), topic.end());
    append(input, data);
    Hash hash;
    SHA256(input.data(), input.size(), hash.data());
    MessageId id;
    std::copy_n(hash.begin(), id.size(), id.begin());
    return id;
}

static constexpr std::string_view operation_topics[]{
    "proposer_slashing", "attester_slashing", "voluntary_exit", "bls_to_execution_change"};

Gossip::Gossip(Choice& choice, std::array<unsigned char, 4> digest) : store(choice), digest(digest) {
    std::string prefix = "/eth2/";
    boost::algorithm::hex_lower(digest.begin(), digest.end(), std::back_inserter(prefix));
    auto add = [&](std::string name) { topics.push_back(prefix + "/" + name + "/ssz_snappy"); };
    add("beacon_block");
    add("beacon_aggregate_and_proof");
    for (auto name : operation_topics) add(std::string(name));
    if (store.response_types(digest).at("BeaconState").progressive) {
        add("execution_payload");
        add("payload_attestation_message");
    }
    for (auto i : store.samples) add("data_column_sidecar_" + std::to_string(i));
}

Verdict Gossip::check(std::string_view topic, Bytes packet, uint64_t now) {
    auto it = std::ranges::find(topics, topic);
    if (it == topics.end()) return Verdict::ignore;
    auto src = reinterpret_cast<const char*>(packet.data());
    size_t size;
    Data raw;
    bool valid = snappy::GetUncompressedLength(src, packet.size(), &size) && size && size <= 10 << 20;
    if (valid) {
        raw.resize(size);
        valid = snappy::RawUncompress(src, packet.size(), reinterpret_cast<char*>(raw.data()));
    }
    if (seen.size() == 4096) seen.clear();
    if (!seen.insert(gossip_id(topic, valid ? Bytes(raw) : packet, valid)).second) return Verdict::ignore;
    if (!valid) return Verdict::reject;
    const auto& types = store.response_types(digest);
    auto load = [&](const char* type) { return decode(types.at(type), raw); };
    constexpr uint64_t skew = 500;
    std::string_view name;
    auto pass = [&](Verdict verdict, Value& value) {
        if (verdict == Verdict::valid && accepted) accepted(name, std::move(value));
        if (verdict == Verdict::ignore && early && (name == "beacon_block" || name == "execution_payload")) early(name, std::move(value));
        return verdict;
    };
    try {
        topic.remove_suffix(std::string_view("/ssz_snappy").size());
        name = topic.substr(topic.rfind('/') + 1);
        if (name == "beacon_block") {
            auto block = load("SignedBeaconBlock");
            return pass(store.block_gossip(block, now, skew), block);
        }
        if (name == "beacon_aggregate_and_proof") {
            auto vote = load("SignedAggregateAndProof");
            return pass(store.attestation_gossip(vote, now, skew, {}), vote);
        }
        if (!types.at("BeaconState").progressive && (name == "execution_payload" || name == "payload_attestation_message"))
            return Verdict::ignore;
        if (name == "execution_payload") {
            auto envelope = load("SignedExecutionPayloadEnvelope");
            return pass(store.envelope_gossip(envelope), envelope);
        }
        if (name == "payload_attestation_message") {
            auto vote = load("PayloadAttestationMessage");
            return pass(store.payload_gossip(vote, now, skew, store.fork_slot / store.slots), vote);
        }
        constexpr std::string_view column = "data_column_sidecar_";
        if (name.starts_with(column)) {
            auto subnet = std::stoul(std::string(name.substr(column.size())));
            return store.column_gossip(load("DataColumnSidecar"), now, skew, subnet, nullptr);
        }
        auto op = std::ranges::find(operation_topics, name);
        if (op == std::end(operation_topics)) return Verdict::ignore;
        auto kind = OperationGossip::Kind(op - operation_topics);
        const char* types[]{"ProposerSlashing", "AttesterSlashing", "SignedVoluntaryExit", "SignedBLSToExecutionChange"};
        auto operation = load(types[kind]);
        auto& state = store.blocks.at(store.head().id).state;
        auto verdict = operations.check(store.rules_of(state), state, operation,
                                        kind, now, store.duration * 1000, skew, store.disable_slashings);
        return kind == OperationGossip::attester ? pass(verdict, operation) : verdict;
    } catch (const std::invalid_argument&) {
        return Verdict::reject;
    }
}
}
