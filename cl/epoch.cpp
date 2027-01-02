#include "epoch.hpp"
#include "operations.hpp"
#include "../beacon.hpp"
#include "../seal.hpp"
#include "../eth_header.hpp"
#include "../trie.hpp"
#include <algorithm>
#include <boost/endian/conversion.hpp>
#include <cmath>
#include <blst.h>
#include <openssl/sha.h>

namespace n42::cl {
using namespace boost::endian;
using Values = std::vector<Value>;
constexpr uint64_t eth = 1'000'000'000;
constexpr unsigned weights[] = {14, 26, 14};

uint64_t get(const Value& v, size_t i) {
    if (i >= v.bytes.size()/8) throw std::out_of_range("SSZ uint64");
    return load_little_u64(v.bytes.data() + 8*i);
}
static void put(Value& v, uint64_t n, size_t i = 0) {
    if (i >= v.bytes.size()/8) throw std::out_of_range("SSZ uint64");
    store_little_u64(v.bytes.data() + 8*i, n);
}
static Value number(uint64_t n) { Value v{Data(8), {}}; put(v, n); return v; }
static Value bytes(const Hash& h) { return {Data(h.begin(), h.end()), {}}; }
bool active(const Values& v, uint64_t e) { return get(v[5]) <= e && e < get(v[6]); }
static uint64_t cap(const Value& credentials) { return (credentials.bytes[0] == 2 ? 2048 : 32) * eth; }
static auto by_key(Values& registry, const Value& key) {
    return std::ranges::find_if(registry, [&](auto& v) { return v.children[0].bytes == key.bytes; });
}
static uint64_t sub(uint64_t a, uint64_t b) { return a - std::min(a, b); }

static constexpr uint64_t extra_epochs(uint64_t amount, uint64_t left, uint64_t limit) {
    return amount <= left ? 0 : 1 + (amount - left - 1) / limit;
}
static_assert(extra_epochs(64, 64, 64) == 0 && extra_epochs(192, 64, 64) == 2 &&
              extra_epochs(193, 64, 64) == 3);

static Hash sha(Bytes data) {
    Hash out;
    if (!SHA256(data.data(), data.size(), out.data())) throw std::runtime_error("SHA256 unavailable");
    return out;
}

static Hash indexed_hash(const Hash& seed, uint64_t index) {
    std::array<unsigned char, 40> input;
    std::ranges::copy(seed, input.begin());
    store_little_u64(input.data() + 32, index);
    return sha(input);
}

// State and validator positions follow the field order in types.cpp.
struct Epoch {
    const Schema& types;
    Values& s;
    Values& validators = s[11].children;
    size_t slots = types.at("ProposerLookahead").limit / 2;
    bool minimal = slots == 8, gloas = types.at("BeaconState").progressive;
    uint64_t now = get(s[2]) / slots, prev = sub(now, 1), finalized = get(s[20].children[0]);

    uint64_t flags(size_t i, uint64_t e) const {
        auto& v = validators[i].children;
        return active(v, e) && !v[3].bytes[0] ? s[e == now ? 16 : 15].bytes.at(i) : 0;
    }

    uint64_t balance(uint64_t e, unsigned flag = 0) const {
        uint64_t sum = 0;
        for (size_t i = 0; i < validators.size(); ++i) {
            auto& v = validators[i].children;
            if (flag ? flags(i, e) & flag : active(v, e)) sum += get(v[2]);
        }
        return std::max(eth, sum);
    }

    uint64_t churn(bool exiting) const {
        auto n = balance(now) / ((minimal ? 32 : 65536) / (gloas ? 2 : 1));
        auto floor = (minimal ? 64 : 128) * eth;
        n = std::max(floor, n - n % eth);
        return gloas && exiting ? n : std::min(n, 2 * floor);
    }

    bool reserve_exit(uint64_t amount, uint64_t limit, size_t queue = 30) {
        auto epoch = std::max(now + 5, get(s[queue + 1]));
        auto left = epoch > get(s[queue + 1]) ? limit : get(s[queue]);
        auto extra = extra_epochs(amount, left, limit);
        if (epoch > UINT64_MAX - 256 - extra) return false;
        put(s[queue], left + extra * limit - amount);
        put(s[queue + 1], epoch + extra);
        return true;
    }

    bool exit(Values& v, uint64_t limit, size_t queue = 30) {
        if (get(v[6]) != UINT64_MAX) return true;
        if (!reserve_exit(get(v[2]), limit, queue)) return false;
        put(v[6], get(s[queue + 1]));
        put(v[7], get(s[queue + 1]) + 256);
        return true;
    }

    bool can_exit(const Values& v) const {
        return get(v[6]) == UINT64_MAX && active(v, now) && now - get(v[5]) >= (minimal ? 64 : 256);
    }

    uint64_t pending(size_t index) const {
        uint64_t amount = 0;
        for (auto& w : s[35].children) if (get(w.children[0]) == index) amount += get(w.children[1]);
        return amount;
    }

    bool registry() {
        auto limit = churn(true);
        for (auto& validator : validators) {
            auto& v = validator.children;
            if (get(v[4]) == UINT64_MAX && get(v[2]) >= 32 * eth) put(v[4], now + 1);
            else if (active(v, now) && get(v[2]) <= 16 * eth) {
                if (!exit(v, limit)) return false;
            } else if (get(v[4]) <= finalized && get(v[5]) == UINT64_MAX) put(v[5], now + 5);
        }
        return true;
    }

    void justification() {
        if (now <= 1) return;
        auto old = s[18];
        s[18] = s[19];
        auto& bits = s[17].bytes[0];
        bits = (bits << 1) & 15;
        auto total = balance(now);
        for (auto e : {prev, now}) if (3 * balance(e, 2) >= 2 * total) {
            bits |= e == prev ? 2 : 1;
            s[19].children = {number(e), s[5].children[e * slots % s[5].children.size()]};
        }
        auto finalize = [&](const Value& checkpoint, unsigned mask, unsigned age) {
            if ((bits & mask) == mask && get(checkpoint.children[0]) + age == now) s[20] = checkpoint;
        };
        finalize(old, 14, 3);
        finalize(old, 6, 2);
        finalize(s[18], 7, 2);
        finalize(s[18], 3, 1);
    }

    uint64_t builder_pending(size_t index) const {
        uint64_t total = 0;
        auto add = [&](const Value& w) { if (get(w.children[2]) == index) total += get(w.children[1]); };
        for (auto& w : s[42].children) add(w);
        for (auto& p : s[41].children) add(p.children[1]);
        return total;
    }

    static uint64_t base_reward(uint64_t total) {
        auto divisor = uint64_t(std::sqrt(total));
        if (divisor > total / divisor) --divisor;
        return eth * 64 / divisor;
    }

    bool eligible(const Values& v) const {
        return active(v, prev) || (v[3].bytes[0] && prev + 1 < get(v[7]));
    }

    void inactivity() {
        if (!now) return;
        for (size_t i = 0; i < validators.size(); ++i) if (eligible(validators[i].children)) {
            auto score = get(s[21], i);
            score = flags(i, prev) & 2 ? sub(score, 1) : score + 4;
            put(s[21], prev > finalized + 4 ? score : sub(score, 16), i);
        }
    }

    void deltas(auto apply) const {
        auto total = balance(now);
        auto base = base_reward(total);
        uint64_t participating[] = {balance(prev, 1), balance(prev, 2), balance(prev, 4)};
        for (size_t i = 0; i < validators.size(); ++i) {
            auto& v = validators[i].children;
            if (!eligible(v)) continue;
            auto mask = flags(i, prev), effective = get(v[2]);
            for (unsigned j = 0; j < 3; ++j) {
                auto weighted = effective / eth * base * weights[j];
                if (mask & (1 << j)) {
                    if (prev <= finalized + 4) apply(i, j, weighted * (participating[j] / eth) / (total / eth * 64), 0);
                } else if (j != 2) apply(i, j, 0, weighted / 64);
            }
            if (!(mask & 2)) apply(i, 3, 0, effective * get(s[21], i) / (4 * 16777216));
        }
    }

    bool valid_deposit(const Values& d, unsigned char kind) const {
        auto domain = proposer_domain(types.network.genesis, {});
        domain[0] = kind;
        auto object = root(types.at("DepositMessage"), {{}, {d[0], d[1], d[2]}});
        auto signing = root(types.at("SigningData"), {{}, {bytes(object), bytes(domain)}});
        return verify_bls_signature(d[0].bytes, signing, d[3].bytes);
    }

    void deposits() {
        auto& queue = s[34].children;
        auto left = get(s[29]) + churn(false);
        put(s[29], 0);
        Values postponed;
        size_t i = 0;
        for (; i < queue.size() && i < 16; ++i) {
            auto& d = queue[i].children;
            if (s.size() == 37 && get(d[4]) && get(s[10]) < get(s[28])) break;
            if (get(d[4]) > finalized * slots) break;
            auto it = by_key(validators, d[0]);
            auto amount = get(d[2]);
            if (it == validators.end() || get(it->children[7]) > now) {
                if (it != validators.end() && get(it->children[6]) != UINT64_MAX) {
                    postponed.push_back(std::move(queue[i]));
                    continue;
                }
                if (amount > left) { put(s[29], left); break; }
                left -= amount;
            }
            if (it != validators.end()) {
                auto index = it - validators.begin();
                put(s[12], get(s[12], index) + amount, index);
                continue;
            }
            if (!valid_deposit(d, 3)) continue;
            auto effective = number(std::min(amount - amount % eth, cap(d[1])));
            auto far = number(UINT64_MAX);
            validators.push_back({{}, {d[0], d[1], effective, Value{{0}, {}}, far, far, far, far}});
            append(s[12].bytes, d[2].bytes);
            for (auto field : {15, 16}) s[field].bytes.push_back(0);
            s[21].bytes.resize(s[21].bytes.size() + 8);
        }
        queue.erase(queue.begin(), queue.begin() + i);
        for (auto& d : postponed) queue.push_back(std::move(d));
    }

    Hash seed(uint64_t epoch, unsigned char domain) const {
        Data input{domain, 0, 0, 0};
        append(input, number(epoch).bytes);
        auto& mixes = s[13].children;
        append(input, mixes[(epoch + mixes.size() - 2) % mixes.size()].bytes);
        return sha(input);
    }

    size_t shuffle(size_t index, size_t count, const Hash& seed) const {
        std::array<unsigned char, 37> input{};
        std::ranges::copy(seed, input.begin());
        for (unsigned round = 0; round < (minimal ? 10 : 90); ++round) {
            input[32] = round;
            auto pivot = load_little_u64(sha(Bytes(input).first(33)).data()) % count;
            size_t flip = (pivot + count - index) % count;
            auto pos = std::max(index, flip);
            store_little_u32(input.data() + 33, pos / 256);
            if (sha(input)[pos % 256 / 8] & (1 << (pos % 8))) index = flip;
        }
        return index;
    }

    using Indices = std::vector<size_t>;
    Hash signing(const Hash& object, unsigned char kind, uint64_t epoch) const {
        auto& fork = s[3].children;
        std::array<unsigned char, 4> version;
        std::ranges::copy(fork[epoch < get(fork[2]) ? 0 : 1].bytes, version.begin());
        Hash genesis;
        std::ranges::copy(s[1].bytes, genesis.begin());
        auto domain = proposer_domain(version, genesis);
        domain[0] = kind;
        return root(types.at("SigningData"), {{}, {bytes(object), bytes(domain)}});
    }

    bool slashable(size_t i) const {
        auto& v = validators[i].children;
        return !v[3].bytes[0] && get(v[5]) <= now && now < get(v[7]);
    }

    bool slash(size_t i) {
        auto& v = validators[i].children;
        if (!exit(v, churn(true))) return false;
        v[3].bytes[0] = 1;
        auto length = s[14].bytes.size()/8;
        put(v[7], std::max<uint64_t>(get(v[7]), now + length));
        put(s[14], get(s[14], now % length) + get(v[2]), now % length);
        auto reward = get(v[2]) / 4096;
        put(s[12], sub(get(s[12], i), reward), i);
        auto proposer = proposer_index();
        put(s[12], get(s[12], proposer) + reward, proposer);
        if (gloas) for (auto& p : s[41].children) if (get(p.children[2]) == i) {
            auto& type = types.at("BuilderPendingPayment");
            p = decode(type, Data(type.fixed));
        }
        return true;
    }

    bool verify_indices(const Indices& indices, const Hash& message, const Value& signature) const {
        if (indices.empty()) return false;
        blst_p1 sum{};
        for (auto i : indices) {
            if (i >= validators.size()) return false;
            blst_p1_affine key;
            if (blst_p1_uncompress(&key, validators[i].children[0].bytes.data()) != BLST_SUCCESS) return false;
            blst_p1_add_or_double_affine(&sum, &sum, &key);
        }
        std::array<unsigned char, 48> key;
        blst_p1_compress(key.data(), &sum);
        return verify_bls_signature(key, message, signature.bytes);
    }

    Indices select(const Indices& candidates, const Hash& seed, size_t count, bool shuffled) const {
        if (candidates.empty()) throw std::invalid_argument("empty committee");
        Indices result;
        Hash random;
        for (size_t i = 0; result.size() < count; ++i) {
            if (i % 16 == 0) random = indexed_hash(seed, i / 16);
            auto pos = i % candidates.size();
            auto index = candidates[shuffled ? shuffle(pos, candidates.size(), seed) : pos];
            auto threshold = load_little_u16(random.data() + 2 * (i % 16));
            if (get(validators[index].children[2]) * 65535 >= 2048 * eth * threshold) result.push_back(index);
        }
        return result;
    }

    uint64_t proposer_index() const {
        if (s.size() > 37) return get(s[37], get(s[2]) % slots);
        Indices indices;
        for (size_t i = 0; i < validators.size(); ++i)
            if (active(validators[i].children, now)) indices.push_back(i);
        return select(indices, indexed_hash(seed(now, 0), get(s[2])), 1, true).front();
    }

    void committees(bool sync, bool ptc, uint64_t ahead = 2) {
        auto epoch = now + (sync ? 1 : ahead);
        if (sync && epoch % (minimal ? 8 : 256)) return;
        Indices indices;
        for (size_t i = 0; i < validators.size(); ++i) {
            auto& v = validators[i].children;
            if (active(v, epoch) && (sync || ptc || !gloas || !v[3].bytes[0])) indices.push_back(i);
        }
        auto base = seed(epoch, sync ? 7 : ptc ? 12 : 0);
        if (sync) {
            s[22] = s[23];
            auto& committee = s[23].children;
            auto& keys = committee[0].children;
            blst_p1 sum{};
            size_t i = 0;
            for (auto index : select(indices, base, keys.size(), true)) {
                auto& key = validators[index].children[0];
                blst_p1_affine pk;
                if (blst_p1_uncompress(&pk, key.bytes.data()) != BLST_SUCCESS) throw std::invalid_argument("sync key");
                blst_p1_add_or_double_affine(&sum, &sum, &pk);
                keys[i++] = key;
            }
            blst_p1_compress(committee[1].bytes.data(), &sum);
        } else if (ptc) {
            auto& window = s.at(45).children;
            std::rotate(window.begin(), window.begin() + slots, window.end());
            auto attester = seed(epoch, 1);
            for (size_t i = 0; i < slots; ++i) {
                Indices committee;
                for (auto j = indices.size() * i / slots; j < indices.size() * (i+1) / slots; ++j)
                    committee.push_back(indices[shuffle(j, indices.size(), attester)]);
                auto& target = window[window.size() - slots + i];
                size_t j = 0;
                for (auto index : select(committee, indexed_hash(base, epoch * slots + i), target.bytes.size()/8, false))
                    put(target, index, j++);
            }
        } else {
            for (size_t i = 0; i < slots; ++i) {
                put(s[37], get(s[37], i + slots), i);
                put(s[37], select(indices, indexed_hash(base, epoch * slots + i), 1, true).front(), i + slots);
            }
        }
    }

    bool step(std::string_view name) {
        auto& mixes = s[13].children;
        auto length = s[14].bytes.size() / 8;
        if (name == "registry_updates") return registry();
        if (name == "sync_committee_updates" || name == "ptc_window" || name == "proposer_lookahead")
            committees(name == "sync_committee_updates", name == "ptc_window");
        else if (name == "pending_deposits" || name == "pending_deposits_churn") deposits();
        else if (name == "justification_and_finalization") justification();
        else if (name == "inactivity_updates") inactivity();
        else if (name == "rewards_and_penalties") {
            if (now) deltas([&](size_t i, unsigned, uint64_t reward, uint64_t penalty) {
                put(s[12], sub(get(s[12], i) + reward, penalty), i);
            });
        }
        else if (name == "eth1_data_reset") {
            if ((now + 1) % (minimal ? 4 : 64) == 0) s[9].children.clear();
        } else if (name == "slashings_reset") put(s[14], 0, (now + 1) % length);
        else if (name == "randao_mixes_reset") mixes[(now + 1) % mixes.size()] = mixes[now % mixes.size()];
        else if (name == "participation_flag_updates") {
            s[15].bytes.swap(s[16].bytes);
            s[16].bytes.assign(validators.size(), 0);
        } else if (name == "historical_summaries_update") {
            if ((now + 1) * slots % s[5].children.size() == 0)
                s[27].children.push_back({{}, {bytes(root(types.at("BlockRoots"), s[5])),
                                               bytes(root(types.at("StateRoots"), s[6]))}});
        } else if (name == "slashings") {
            uint64_t sum = 0;
            for (size_t i = 0; i < length; ++i) sum += get(s[14], i);
            auto total = balance(now);
            auto penalty = std::min(3 * sum, total) / (total / eth);
            for (size_t i = 0; i < validators.size(); ++i) {
                auto& v = validators[i].children;
                if (v[3].bytes[0] && get(v[7]) == now + length / 2)
                    put(s[12], sub(get(s[12], i), penalty * (get(v[2]) / eth)), i);
            }
        } else if (name == "effective_balance_updates") {
            for (size_t i = 0; i < validators.size(); ++i) {
                auto& v = validators[i].children;
                auto b = get(s[12], i), e = get(v[2]);
                if (b + eth/4 < e || e + 5*eth/4 < b) put(v[2], std::min(b - b % eth, cap(v[1])));
            }
        } else if (name == "pending_consolidations") {
            auto& queue = s[36].children;
            auto it = queue.begin();
            for (; it != queue.end(); ++it) {
                auto from = get(it->children[0]), to = get(it->children[1]);
                auto& v = validators.at(from).children;
                if (v[3].bytes[0]) continue;
                if (get(v[7]) > now + 1) break;
                auto amount = std::min(get(s[12], from), get(v[2]));
                put(s[12], get(s[12], from) - amount, from);
                put(s[12], get(s[12], to) + amount, to);
            }
            queue.erase(queue.begin(), it);
        } else if (name == "builder_pending_payments") {
            auto threshold = balance(now) / slots * 6 / 10;
            auto& payments = s.at(41).children;
            auto& type = types.at("BuilderPendingPayment");
            auto empty = decode(type, Data(type.fixed));
            for (size_t i = 0; i < slots; ++i) {
                if (get(payments[i].children[0]) >= threshold) s[42].children.push_back(payments[i].children[1]);
                payments[i] = std::move(payments[i + slots]);
                payments[i + slots] = empty;
            }
        } else throw std::invalid_argument("unimplemented");
        return true;
    }
};

bool process_epoch_step(const Schema& types, Value& state, std::string_view name) {
    return Epoch{types, state.children}.step(name);
}

static Verdict validate_exit(const Schema& types, Value& state, const Value& request) {
    Epoch e{types, state.children};
    auto& message = request.children[0];
    auto index = get(message.children[1]);
    if (index >= e.validators.size()) return Verdict::reject;
    auto& v = e.validators[index].children;
    if (get(v[6]) != UINT64_MAX) return Verdict::ignore;
    if (!e.can_exit(v)) return Verdict::reject;
    if (e.pending(index)) return Verdict::ignore;
    Hash genesis;
    std::ranges::copy(e.s[1].bytes, genesis.begin());
    auto domain = proposer_domain(types.network.capella, genesis);
    domain[0] = 4; // Voluntary exits always use the Capella fork version.
    auto object = root(types.at("VoluntaryExit"), message);
    auto signing = root(types.at("SigningData"), {{}, {bytes(object), bytes(domain)}});
    return verify_bls_signature(v[0].bytes, signing, request.children[1].bytes) ? Verdict::valid : Verdict::reject;
}

bool process_voluntary_exit(const Schema& types, Value& state, const Value& request) {
    Epoch e{types, state.children};
    auto& message = request.children[0].children;
    if (get(message[0]) > e.now || validate_exit(types, state, request) != Verdict::valid) return false;
    return e.exit(e.validators[get(message[1])].children, e.churn(true));
}

bool process_withdrawal_request(const Schema& types, Value& state, const Value& request) {
    Epoch e{types, state.children};
    auto& r = request.children;
    auto amount = get(r[2]);
    auto& queue = e.s[35].children;
    if (amount && queue.size() == (e.minimal ? 64 : 134217728)) return true;
    auto it = by_key(e.validators, r[1]);
    if (it == e.validators.end()) return true;
    auto& v = it->children;
    auto& cred = v[1].bytes;
    if ((cred[0] != 1 && cred[0] != 2) || !std::ranges::equal(Bytes(cred).subspan(12), r[0].bytes) ||
        !e.can_exit(v)) return true;
    auto index = it - e.validators.begin();
    auto pending = e.pending(index);
    if (!amount) return pending || e.exit(v, e.churn(true));
    auto excess = sub(get(e.s[12], index), 32 * eth + pending);
    if (!excess || cred[0] != 2 || get(v[2]) < 32 * eth) return true;
    amount = std::min(amount, excess);
    if (!e.reserve_exit(amount, e.churn(true))) return false;
    queue.push_back({{}, {number(index), number(amount), number(get(e.s[31]) + 256)}});
    return true;
}

bool process_consolidation_request(const Schema& types, Value& state, const Value& request) {
    Epoch e{types, state.children};
    auto& r = request.children;
    auto source = by_key(e.validators, r[1]);
    if (source == e.validators.end()) return true;
    auto index = source - e.validators.begin();
    auto& v = source->children;
    auto& cred = v[1].bytes;
    if (!std::ranges::equal(Bytes(cred).subspan(12), r[0].bytes)) return true;
    if (r[1].bytes == r[2].bytes) {
        if (cred[0] != 1 || !active(v, e.now) || get(v[6]) != UINT64_MAX) return true;
        cred[0] = 2;
        auto excess = sub(get(e.s[12], index), 32 * eth);
        if (excess) {
            put(e.s[12], 32 * eth, index);
            Value infinity{Data(96), {}};
            infinity.bytes[0] = 0xc0;
            e.s[34].children.push_back({{}, {v[0], v[1], number(excess), infinity, number(0)}});
        }
        return true;
    }
    auto& queue = e.s[36].children;
    if (queue.size() == (e.minimal ? 64 : 262144) || (cred[0] != 1 && cred[0] != 2) ||
        !e.can_exit(v) || e.pending(index)) return true;
    auto target = by_key(e.validators, r[2]);
    if (target == e.validators.end()) return true;
    auto& t = target->children;
    if (t[1].bytes[0] != 2 || !active(t, e.now) || get(t[6]) != UINT64_MAX) return true;
    auto limit = e.balance(e.now) / (e.minimal ? 32 : 65536);
    limit -= limit % eth;
    if (!e.gloas) limit = sub(limit, (e.minimal ? 128 : 256) * eth);
    if (limit <= 32 * eth) return true;
    if (!e.exit(v, limit, 32)) return false;
    queue.push_back({{}, {number(index), number(target - e.validators.begin())}});
    return true;
}

static Value new_builder(const Values& d, uint64_t epoch) {
    Value address{Data(d[1].bytes.begin() + 12, d[1].bytes.end()), {}};
    return {{}, {d[0], Value{{0}, {}}, address, d[2], number(epoch), number(UINT64_MAX)}};
}

bool process_builder_deposit_request(const Schema& types, Value& state, const Value& request) {
    Epoch e{types, state.children};
    auto& d = request.children;
    if (d[1].bytes[0] != 0xb0) return true;
    auto& builders = e.s.at(38).children;
    auto it = by_key(builders, d[0]);
    if (it != builders.end()) {
        auto& b = it->children;
        if (get(b[5]) != UINT64_MAX && !get(b[3])) put(b[5], e.now + (e.minimal ? 2 : 64));
        put(b[3], get(b[3]) + get(d[2]));
    } else if (e.valid_deposit(d, 14)) {
        auto builder = new_builder(d, e.now);
        auto free = std::ranges::find_if(builders, [&](auto& b) {
            return get(b.children[5]) <= e.now && !get(b.children[3]);
        });
        if (free == builders.end()) builders.push_back(std::move(builder));
        else *free = std::move(builder);
    }
    return true;
}

bool process_builder_exit_request(const Schema& types, Value& state, const Value& request) {
    Epoch e{types, state.children};
    auto& builders = e.s.at(38).children;
    auto it = by_key(builders, request.children[1]);
    if (it == builders.end()) return true;
    auto& b = it->children;
    if (get(b[4]) >= e.finalized || get(b[5]) != UINT64_MAX || b[2].bytes != request.children[0].bytes) return true;
    if (e.builder_pending(it - builders.begin())) return true;
    put(b[5], e.now + (e.minimal ? 2 : 64));
    return true;
}

bool process_withdrawals(const Schema& types, Value& state, const Value& payload) {
    Epoch e{types, state.children};
    auto& s = e.s;
    if (e.gloas && s[24].bytes != s[43].children[2].bytes) return true;
    auto& type = types.at("Withdrawals");
    constexpr uint64_t builder = uint64_t{1} << 40;
    size_t sweep = e.minimal ? 16 : 16384;
    Value expected;
    auto& out = expected.children;
    auto add = [&](uint64_t index, const Value& address, uint64_t amount) {
        out.push_back({{}, {number(get(s[25]) + out.size()), number(index),
                            Value{Data(address.bytes.end() - 20, address.bytes.end()), {}}, number(amount)}});
    };
    auto remaining = [&](uint64_t index, uint64_t balance) {
        for (auto& w : out) if (get(w.children[1]) == index) balance = sub(balance, get(w.children[3]));
        return balance;
    };
    size_t paid = 0, processed = 0;
    if (e.gloas) {
        for (auto& entry : s[42].children) {
            if (out.size() == type.limit - 1) break;
            auto& w = entry.children;
            auto index = get(w[2]);
            if (index >= s[38].children.size()) return false;
            add(builder | index, w[0], get(w[1]));
            ++paid;
        }
    }
    auto limit = std::min(type.limit - 1, paid + (e.minimal ? 2 : 8));
    for (auto& entry : s[35].children) {
        auto& w = entry.children;
        if (out.size() == limit || get(w[2]) > e.now) break;
        auto index = get(w[0]);
        if (index >= e.validators.size()) return false;
        auto& v = e.validators[index].children;
        auto balance = remaining(index, get(s[12], index));
        if (get(v[6]) == UINT64_MAX && get(v[2]) >= 32 * eth && balance > 32 * eth)
            add(index, v[1], std::min(balance - 32 * eth, get(w[1])));
        ++processed;
    }
    uint64_t cursor = 0;
    if (e.gloas && !s[38].children.empty()) {
        auto& builders = s[38].children;
        cursor = get(s[39]);
        for (size_t i = 0; i < std::min(sweep, builders.size()) && out.size() < type.limit - 1; ++i) {
            if (cursor >= builders.size()) return false;
            auto& b = builders[cursor].children;
            auto balance = remaining(builder | cursor, get(b[3]));
            if (balance && get(b[5]) <= e.now) add(builder | cursor, b[2], balance);
            cursor = (cursor + 1) % builders.size();
        }
    }
    auto count = e.validators.size();
    auto index = get(s[26]);
    if (index >= count) return false;
    for (size_t i = 0; i < std::min(sweep, count) && out.size() < type.limit; ++i) {
        auto& v = e.validators[index].children;
        auto balance = remaining(index, get(s[12], index));
        auto prefix = v[1].bytes[0];
        if (prefix == 1 || prefix == 2) {
            if (balance && get(v[7]) <= e.now) add(index, v[1], balance);
            else if (get(v[2]) == cap(v[1]) && balance > get(v[2])) add(index, v[1], balance - get(v[2]));
        }
        index = (index + 1) % count;
    }
    if (!e.gloas && encode(type, expected) != encode(type, payload.children[14])) return false;
    for (auto& entry : out) {
        auto& w = entry.children;
        auto id = get(w[1]), amount = get(w[3]);
        if (id & builder) {
            auto& balance = s[38].children[id ^ builder].children[3];
            put(balance, sub(get(balance), amount));
        } else put(s[12], sub(get(s[12], id), amount), id);
    }
    put(s[25], get(s[25]) + out.size());
    put(s[26], out.size() == type.limit ? index : (get(s[26]) + sweep) % count);
    s[35].children.erase(s[35].children.begin(), s[35].children.begin() + processed);
    if (e.gloas) {
        if (!s[38].children.empty()) put(s[39], cursor % s[38].children.size());
        s[42].children.erase(s[42].children.begin(), s[42].children.begin() + paid);
        s[44] = std::move(expected);
    }
    return true;
}

bool process_proposer_slashing(const Schema& types, Value& state, const Value& proof) {
    Epoch e{types, state.children};
    auto& a = proof.children[0].children[0].children;
    auto& b = proof.children[1].children[0].children;
    auto index = get(a[1]);
    if (get(a[0]) != get(b[0]) || index != get(b[1]) || index >= e.validators.size() || !e.slashable(index))
        return false;
    if (a[2].bytes == b[2].bytes && a[3].bytes == b[3].bytes && a[4].bytes == b[4].bytes) return false;
    for (auto& h : proof.children) {
        auto message = e.signing(root(types.at("BeaconBlockHeader"), h.children[0]), 0, get(a[0]) / e.slots);
        if (!verify_bls_signature(e.validators[index].children[0].bytes, message, h.children[1].bytes)) return false;
    }
    return e.slash(index);
}

void Votes::record(size_t id, Message vote, size_t period) {
    if (equivocating.contains(id)) return;
    auto [it, added] = latest.try_emplace(id, vote);
    if (!added && vote.slot / period > it->second.slot / period) it->second = vote;
}

void Votes::accept(const Votes& block, size_t period) {
    for (auto id : block.equivocating) {
        latest.erase(id);
        equivocating.insert(id);
    }
    for (auto& [id, vote] : block.latest) record(id, vote, period);
}

bool process_attester_slashing(const Schema& types, Value& state, const Value& proof, Votes& votes, bool apply) {
    Epoch e{types, state.children};
    auto& a = proof.children[0].children[1];
    auto& b = proof.children[1].children[1];
    auto target = [](auto& d) { return get(d.children[4].children[0]); };
    auto source = [](auto& d) { return get(d.children[3].children[0]); };
    auto& type = types.at("AttestationData");
    if (!(target(a) == target(b) && encode(type, a) != encode(type, b)) &&
        !(source(a) < source(b) && target(b) < target(a))) return false;
    Epoch::Indices sets[2];
    for (size_t k = 0; k < 2; ++k) {
        auto& att = proof.children[k].children;
        for (size_t i = 0; i < att[0].bytes.size()/8; ++i) {
            auto index = get(att[0], i);
            if (i && index <= sets[k].back()) return false;
            sets[k].push_back(index);
        }
        if (!e.verify_indices(sets[k], e.signing(root(type, att[1]), 1, target(att[1])), att[2])) return false;
    }
    bool any = false;
    for (auto i : sets[0]) if (std::ranges::binary_search(sets[1], i)) {
        votes.equivocating.insert(i);
        if (!apply || !e.slashable(i)) continue;
        if (!e.slash(i)) return false;
        any = true;
    }
    return !apply || any;
}

bool process_execution_payload(const Schema& types, Value& state, const Value& body, const Engine& engine, std::optional<size_t> limit) {
    Epoch e{types, state.children};
    auto& s = e.s;
    auto& p = body.children[9].children;
    auto& mixes = s[13].children;
    if (p[0].bytes != s[24].children[12].bytes || p[5].bytes != mixes[e.now % mixes.size()].bytes ||
        get(p[9]) != get(s[0]) + get(s[2]) * (e.minimal ? 6 : 12) || body.children[11].children.size() > limit.value_or(blob_rule(types.network.blobs, e.now).second) ||
        !engine(body))
        return false;
    auto& header = s[24].children;
    header = p;
    header[13] = bytes(root(types.at("Transactions"), p[13]));
    header[14] = bytes(root(types.at("Withdrawals"), p[14]));
    return true;
}

static bool bit(const Value& bits, size_t i) { return bits.bytes.at(i/8) & (1 << (i%8)); }
static bool infinity(const Value& sig) {
    return sig.bytes[0] == 0xc0 && std::all_of(sig.bytes.begin()+1, sig.bytes.end(), [](auto b) { return !b; });
}

bool current_slot(uint64_t slot, uint64_t genesis_ms, uint64_t time_ms, uint64_t slot_ms, uint64_t disparity) {
    return time_ms + disparity >= genesis_ms && slot <= (time_ms + disparity - genesis_ms) / slot_ms &&
           time_ms <= genesis_ms + (slot + 1) * slot_ms + disparity;
}

Verdict OperationGossip::check(const Schema& types, Value& state, const Value& input, Kind kind,
                               uint64_t time_ms, uint64_t slot_ms, uint64_t disparity, uint64_t disable_slashings) {
    Epoch e{types, state.children};
    auto future = [&](uint64_t epoch) {
        auto now = time_ms + disparity, genesis = get(e.s[0]) * 1000;
        return now < genesis || (now - genesis) / (slot_ms * e.slots) < epoch;
    };
    auto& first = input.children[0].children;
    std::set<uint64_t> indices;
    if (kind == exiting) {
        if (future(get(first[0]))) return Verdict::ignore;
        indices.insert(get(first[1]));
    } else if (kind == attester) {
        if (!future(disable_slashings)) return Verdict::ignore;
        std::set<uint64_t> left;
        for (size_t i = 0; i < first[0].bytes.size()/8; ++i) left.insert(get(first[0], i));
        auto& right = input.children[1].children[0];
        for (size_t i = 0; i < right.bytes.size()/8; ++i)
            if (left.contains(get(right, i))) indices.insert(get(right, i));
    } else indices.insert(get(kind == proposer ? first[0].children[1] : first[0]));
    if (std::ranges::includes(seen[kind], indices)) return Verdict::ignore;
    if (kind == exiting) {
        auto verdict = validate_exit(types, state, input);
        if (verdict != Verdict::valid) return verdict;
    } else {
        auto copy = state;
        Votes votes;
        bool valid = kind == attester ? process_attester_slashing(types, copy, input, votes) :
                     kind == proposer ? process_proposer_slashing(types, copy, input) :
                                        process_address_change(types, copy, input, types.network.genesis);
        if (!valid) return Verdict::reject;
    }
    seen[kind].merge(indices);
    return Verdict::valid;
}

Verdict SyncGossip::check(const Schema& types, Value& state, const Value& input, bool aggregate,
                          uint64_t subnet, uint64_t time_ms, uint64_t slot_ms, uint64_t disparity) {
    Epoch e{types, state.children};
    auto& proof = input.children[0].children;
    auto& m = aggregate ? proof[1].children : input.children;
    auto slot = get(m[0]), index = get(aggregate ? proof[0] : m[2]);
    if (aggregate) subnet = get(m[2]);
    auto id = std::tuple{aggregate, slot, index, subnet};
    auto genesis = get(e.s[0]) * 1000;
    if (seen.contains(id) || !current_slot(slot, genesis, time_ms, slot_ms, disparity)) return Verdict::ignore;
    auto key = std::tuple{slot, m[1].bytes, subnet};
    if (aggregate) {
        auto it = contributions.find(key);
        if (it != contributions.end()) for (auto& bits : it->second)
            if (std::ranges::equal(bits, m[3].bytes, [](auto a, auto b) { return (a & b) == b; }))
                return Verdict::ignore;
    }
    if (subnet >= 4 || index >= e.validators.size()) return Verdict::reject;
    auto period = e.minimal ? 8 : 256;
    bool next = e.now / period != (slot + 1) / e.slots / period;
    auto& keys = e.s[next ? 23 : 22].children[0].children;
    auto size = keys.size() / 4;
    auto members = std::span(keys).subspan(subnet * size, size);
    auto& pubkey = e.validators[index].children[0].bytes;
    if (std::ranges::find(members, pubkey, &Value::bytes) == members.end()) return Verdict::reject;
    auto epoch = slot / e.slots;
    auto sign = [&](const Hash& object, unsigned char kind) {
        if (!next_version || epoch < next_epoch) return e.signing(object, kind, epoch);
        auto domain = proposer_domain(*next_version, root(types.at("Root"), e.s[1]));
        domain[0] = kind;
        return root(types.at("SigningData"), {{}, {bytes(object), bytes(domain)}});
    };
    auto signing = sign(root(types.at("Root"), m[1]), 7);
    if (aggregate) {
        auto& selection = proof[2].bytes;
        if (load_little_u64(sha(selection).data()) % std::max<size_t>(1, size / 16)) return Verdict::reject;
        auto data = root(types.at("SyncAggregatorSelectionData"), {{}, {m[0], m[2]}});
        auto object = root(types.at("ContributionAndProof"), input.children[0]);
        if (!verify_bls_signature(pubkey, sign(data, 8), selection) ||
            !verify_bls_signature(pubkey, sign(object, 9), input.children[1].bytes)) return Verdict::reject;
        Epoch::Indices voters;
        for (size_t i = 0; i < size; ++i) if (bit(m[3], i))
            voters.push_back(by_key(e.validators, members[i]) - e.validators.begin());
        if (!e.verify_indices(voters, signing, m[4])) return Verdict::reject;
        contributions[key].push_back(m[3].bytes);
    } else if (!verify_bls_signature(pubkey, signing, m[3].bytes)) return Verdict::reject;
    seen.insert(id);
    return Verdict::valid;
}

bool process_sync_aggregate(const Schema& types, Value& state, const Value& aggregate) {
    Epoch e{types, state.children};
    auto& s = e.s;
    auto& keys = s[22].children[0].children;
    auto& bits = aggregate.children[0];
    auto& signature = aggregate.children[1];
    Epoch::Indices committee, voters;
    for (size_t i = 0; i < keys.size(); ++i) {
        auto it = by_key(e.validators, keys[i]);
        if (it == e.validators.end()) return false;
        committee.push_back(it - e.validators.begin());
        if (bit(bits, i)) voters.push_back(committee.back());
    }
    auto previous = sub(get(s[2]), 1);
    auto& block = s[5].children[previous % s[5].children.size()];
    auto message = e.signing(root(types.at("Root"), block), 7, previous / e.slots);
    if (voters.empty() ? !infinity(signature) : !e.verify_indices(voters, message, signature)) return false;
    auto total = e.balance(e.now);
    auto reward = e.base_reward(total) * (total / eth) * 2 / 64 / e.slots / keys.size();
    auto proposer = e.proposer_index();
    for (size_t i = 0; i < keys.size(); ++i) {
        auto id = committee[i]; auto amount = get(s[12], id);
        if (bit(bits, i)) {
            put(s[12], amount + reward, id);
            put(s[12], get(s[12], proposer) + reward / 7, proposer);
        } else put(s[12], sub(amount, reward), id);
    }
    return true;
}

bool process_payload_attestation(const Schema& types, Value& state, const Value& att) {
    Epoch e{types, state.children};
    auto& data = att.children[1];
    auto slot = get(data.children[1]);
    if (data.children[0].bytes != e.s[4].children[2].bytes || !get(e.s[2]) || slot != get(e.s[2]) - 1) return false;
    auto epoch = slot / e.slots;
    if (epoch < get(e.s[3].children[2])) return false;
    auto& ptc = e.s[45].children[(epoch == e.now ? e.slots : 0) + slot % e.slots];
    Epoch::Indices voters;
    for (size_t i = 0; i < ptc.bytes.size()/8; ++i)
        if (bit(att.children[0], i)) voters.push_back(get(ptc, i));
    auto message = e.signing(root(types.at("PayloadAttestationData"), data), 12, epoch);
    return e.verify_indices(voters, message, att.children[2]);
}

// The first epoch of the limit that holds in this one, and the limit.
std::pair<uint64_t, size_t> blob_rule(const std::map<uint64_t, size_t>& schedule, uint64_t epoch) {
    const auto it = schedule.upper_bound(epoch);
    return it == schedule.begin() ? *it : *std::prev(it);
}

Verdict validate_builder_bid(const Schema& types, Value& state, const Value& signed_bid, uint64_t count, const Value* exits) {
    Epoch e{types, state.children};
    auto& bid = signed_bid.children[0];
    auto index = get(bid.children[6]);
    if (index >= e.s[38].children.size()) return Verdict::reject;
    auto& builder = e.s[38].children[index].children;
    if (get(builder[4]) >= e.finalized || get(builder[5]) != UINT64_MAX || builder[1].bytes[0]) return Verdict::reject;
    auto balance = sub(get(builder[3]), e.builder_pending(index));
    if (count >= balance / eth || get(bid.children[8]) > balance - eth) return Verdict::ignore;
    if (exits) for (auto& request : exits->children)
        if (request.children[1].bytes == builder[0].bytes && request.children[0].bytes == builder[2].bytes)
            return Verdict::ignore;
    auto message = e.signing(root(types.at("ExecutionPayloadBid"), bid), 11, e.now);
    return verify_bls_signature(builder[0].bytes, message, signed_bid.children[1].bytes) ? Verdict::valid : Verdict::reject;
}

bool process_execution_payload_bid(const Schema& types, Value& state, const Value& signed_bid, std::optional<size_t> limit) {
    Epoch e{types, state.children};
    auto& s = e.s;
    auto& bid = signed_bid.children[0];
    auto& signature = signed_bid.children[1];
    auto& b = bid.children;
    auto index = get(b[6]), slot = get(b[7]), value = get(b[8]);
    if (!slot || slot != get(s[2]) || b[10].children.size() > limit.value_or(blob_rule(types.network.blobs, e.now).second) ||
        b[0].bytes != s[24].bytes || b[2].bytes == b[0].bytes ||
        b[1].bytes != s[5].children[(slot - 1) % s[5].children.size()].bytes ||
        b[3].bytes != s[13].children[e.now % s[13].children.size()].bytes) return false;
    if (index == UINT64_MAX) {
        if (value || !infinity(signature)) return false;
    } else if (validate_builder_bid(types, state, signed_bid, 0, nullptr) != Verdict::valid) return false;
    if (value) {
        Value withdrawal{{}, {b[4], b[8], b[6]}};
        s[41].children[e.slots + slot % e.slots].children =
            {number(0), withdrawal, number(get(s[37], slot % e.slots))};
    }
    s[43] = bid;
    return true;
}

static bool process_requests(const Schema& types, Value& state, const Value& requests) {
    for (auto& d : requests.children[0].children) if (!process_deposit_request(types, state, d)) return false;
    constexpr auto handlers = std::array{process_withdrawal_request, process_consolidation_request,
                                         process_builder_deposit_request, process_builder_exit_request};
    for (size_t i = 0; i + 1 < requests.children.size(); ++i)
        for (auto& r : requests.children[i+1].children) if (!handlers[i](types, state, r)) return false;
    return true;
}

bool process_parent_execution_payload(const Schema& types, Value& state, const Value& block) {
    Epoch e{types, state.children};
    auto& s = e.s;
    auto& body = block.children[4].children;
    auto& bid = s[43].children;
    auto& requests = body[12];
    if (body[10].children[0].children[0].bytes != bid[2].bytes)
        return std::ranges::all_of(requests.children, [](auto& list) { return list.children.empty(); });
    if (!std::ranges::equal(root(types.at("ExecutionRequests"), requests), bid[11].bytes)) return false;
    auto slot = get(s[4].children[0]), epoch = slot / e.slots;
    if (epoch == e.now || epoch == e.prev) {
        auto& payment = s[41].children[(epoch == e.now ? e.slots : 0) + slot % e.slots];
        if (get(payment.children[1].children[1])) s[42].children.push_back(payment.children[1]);
        auto& type = types.at("BuilderPendingPayment");
        payment = decode(type, Data(type.fixed));
    } else if (get(bid[8])) s[42].children.push_back({{}, {bid[4], bid[8], bid[6]}});
    if (!process_requests(types, state, requests)) return false;
    auto position = slot % s[5].children.size();
    s[40].bytes[position/8] |= 1 << (position%8);
    s[24] = bid[2];
    return true;
}

bool verify_vote(const Schema& types, Value& state, const Value& att, std::vector<size_t>& voters,
                 std::optional<uint64_t> subnet, const Value* signed_proof) {
    Epoch e{types, state.children};
    auto& a = att.children;
    auto& data = a[subnet ? 2 : 1];
    auto slot = get(data.children[0]), epoch = slot / e.slots;
    Epoch::Indices active_set;
    for (size_t i = 0; i < e.validators.size(); ++i)
        if (active(e.validators[i].children, epoch)) active_set.push_back(i);
    auto count = active_set.size();
    auto max = types.at("CommitteeBits").limit;
    auto per_slot = std::clamp<size_t>(count / e.slots / (e.minimal ? 4 : 128), 1, max);
    auto total = per_slot * e.slots;
    auto seed = e.seed(epoch, 1);
    auto message = e.signing(root(types.at("AttestationData"), data), 1, epoch);
    if (subnet) {
        auto index = get(a[0]), validator = get(a[1]);
        auto committee = slot % e.slots * per_slot + index;
        if (index >= per_slot || committee % 64 != *subnet) return false;
        for (size_t j = count * committee / total; j < count * (committee + 1) / total; ++j)
            if (active_set[e.shuffle(j, count, seed)] == validator)
                return e.verify_indices({size_t(validator)}, message, a[3]);
        return false;
    }
    auto length = bit_length(a[0].bytes);
    size_t offset = 0;
    for (size_t i = 0; i < max; ++i) if (bit(a[3], i)) {
        if (i >= per_slot) return false;
        auto committee = (slot % e.slots) * per_slot + i;
        auto before = voters.size();
        auto begin = count * committee / total, end = count * (committee + 1) / total;
        bool member = false;
        for (size_t j = begin; j < end; ++j) {
            if (offset >= length) return false;
            bool voted = bit(a[0], offset++);
            if (!voted && !signed_proof) continue;
            auto id = active_set[e.shuffle(j, count, seed)];
            if (voted) voters.push_back(id);
            if (signed_proof && id == get(signed_proof->children[0].children[0])) member = true;
        }
        if (before == voters.size()) return false;
        if (signed_proof) {
            auto& proof = signed_proof->children[0];
            auto& selection = proof.children[2].bytes;
            if (!member || load_little_u64(sha(selection).data()) % std::max<size_t>(1, (end - begin) / 16)) return false;
            auto& key = e.validators[get(proof.children[0])].children[0].bytes;
            auto selection_root = e.signing(root(types.at("Slot"), data.children[0]), 5, epoch);
            auto proof_root = e.signing(root(types.at("AggregateAndProof"), proof), 6, epoch);
            if (!verify_bls_signature(key, selection_root, selection) ||
                !verify_bls_signature(key, proof_root, signed_proof->children[1].bytes)) return false;
        }
    }
    return offset == length && e.verify_indices(voters, message, a[2]);
}

bool verify_payload_vote(const Schema& types, Value& state, const Value& vote) {
    Epoch e{types, state.children};
    auto& data = vote.children[1];
    auto message = e.signing(root(types.at("PayloadAttestationData"), data), 12, e.now);
    return e.verify_indices({size_t(get(vote.children[0]))}, message, vote.children[2]);
}

uint64_t equivocating_balance(const Schema& types, Value& state, const Value& justified, const Votes& votes) {
    if (votes.equivocating.empty()) return 0;
    Epoch e{types, state.children};
    Epoch::Indices indices;
    for (size_t i = 0; i < e.validators.size(); ++i)
        if (active(e.validators[i].children, e.now)) indices.push_back(i);
    auto slot = get(e.s[2]) % e.slots;
    auto seed = e.seed(e.now, 1);
    uint64_t sum = 0;
    for (size_t i = indices.size() * slot / e.slots; i < indices.size() * (slot + 1) / e.slots; ++i) {
        auto id = indices[e.shuffle(i, indices.size(), seed)];
        if (votes.equivocating.contains(id) && id < justified.children[11].children.size())
            sum += get(justified.children[11].children[id].children[2]);
    }
    return sum;
}

bool process_attestation(const Schema& types, Value& state, const Value& att, uint64_t parent_slot, Votes* votes) {
    Epoch e{types, state.children};
    auto& s = e.s;
    auto& a = att.children;
    auto& d = a[1].children;
    auto slot = get(d[0]), index = get(d[1]), epoch = get(d[4].children[0]);
    if ((epoch != e.now && epoch != e.prev) || epoch != slot / e.slots ||
        slot >= get(s[2]) || index > unsigned(e.gloas)) return false;
    bool current = epoch == e.now;
    auto& checkpoint = types.at("Checkpoint");
    if (encode(checkpoint, d[3]) != encode(checkpoint, s[current ? 19 : 18])) return false;
    auto& roots = s[5].children;
    bool head = d[2].bytes == roots[slot % roots.size()].bytes;
    bool same_slot = !slot || (head && d[2].bytes != roots[(slot - 1) % roots.size()].bytes);
    if (e.gloas) {
        if (same_slot && index) return false;
        if (!same_slot && index != bit(s[40], parent_slot % roots.size())) head = false;
    }
    Epoch::Indices voters;
    if (!verify_vote(types, state, att, voters)) return false;
    auto delay = get(s[2]) - slot;
    unsigned flags = delay <= (e.minimal ? 2 : 5) ? 1 : 0;
    if (d[4].children[1].bytes == roots[epoch * e.slots % roots.size()].bytes)
        flags |= head && delay == 1 ? 6 : 2;
    auto base = e.base_reward(e.balance(e.now));
    uint64_t reward = 0;
    Votes::Message vote{slot, root(types.at("Root"), d[2]), index == 1};
    for (auto id : voters) {
        if (votes) votes->record(id, vote, e.gloas ? 1 : e.slots);
        auto& previous = s[current ? 16 : 15].bytes.at(id);
        auto effective = get(e.validators[id].children[2]);
        for (size_t j = 0; j < 3; ++j)
            if ((flags & ~previous) & (1 << j)) reward += effective / eth * base * weights[j];
        if (e.gloas && same_slot && !previous && flags) {
            auto& p = s[41].children[(current ? e.slots : 0) + slot % e.slots].children;
            if (get(p[1].children[1])) put(p[0], get(p[0]) + effective);
        }
        previous |= flags;
    }
    auto proposer = e.proposer_index();
    put(s[12], get(s[12], proposer) + reward / 448, proposer);
    return true;
}

std::array<Value, 4> reward_deltas(const Schema& types, Value& state) {
    Epoch e{types, state.children};
    std::array<Value, 4> result;
    for (auto& pair : result) pair.children.resize(2, Value{Data(e.validators.size() * 8), {}});
    e.deltas([&](size_t i, unsigned j, uint64_t reward, uint64_t penalty) {
        put(result[j].children[0], reward, i);
        put(result[j].children[1], penalty, i);
    });
    return result;
}

uint64_t proposer_index(const Schema& types, Value& state) {
    return Epoch{types, state.children}.proposer_index();
}

bool advance_slots(const Schema& types, Value& state, uint64_t count) {
    auto& s = state.children;
    auto& type = types.at("BeaconState");
    auto slots = types.at("ProposerLookahead").limit / 2;
    if (count > UINT64_MAX - get(s[2])) return false;
    while (count--) {
        auto slot = get(s[2]); auto index = slot % s[5].children.size();
        auto& header = s[4].children;
        s[6].children[index] = bytes(root(type, state));
        if (header[3].bytes == Data(32)) header[3] = s[6].children[index];
        s[5].children[index] = bytes(root(types.at("BeaconBlockHeader"), s[4]));
        if (type.progressive) {
            auto next = (slot + 1) % s[5].children.size();
            s[40].bytes[next/8] &= ~(1 << (next%8));
        }
        if ((slot + 1) % slots == 0) {
            for (std::string_view step : {"justification_and_finalization", "inactivity_updates",
                 "rewards_and_penalties", "registry_updates", "slashings", "eth1_data_reset",
                 "pending_deposits", "pending_consolidations", "builder_pending_payments",
                 "effective_balance_updates", "slashings_reset", "randao_mixes_reset",
                 "historical_summaries_update", "participation_flag_updates", "sync_committee_updates",
                 "proposer_lookahead", "ptc_window"}) {
                if (s.size() == 37 && step == "proposer_lookahead") continue;
                if (!type.progressive && (step == "builder_pending_payments" || step == "ptc_window")) continue;
                if (!process_epoch_step(types, state, step)) return false;
            }
        }
        put(s[2], slot + 1);
    }
    return true;
}

bool verify_block_signature(const Schema& types, Value& state, const Value& signed_block, bool header) {
    Epoch e{types, state.children};
    auto& block = signed_block.children[0];
    auto proposer = get(block.children[1]);
    if (proposer >= e.validators.size()) return false;
    auto message = e.signing(root(types.at(header ? "BeaconBlockHeader" : "BeaconBlock"), block), 0, get(block.children[0]) / e.slots);
    return verify_bls_signature(e.validators[proposer].children[0].bytes, message, signed_block.children[1].bytes);
}

bool apply_block(const Schema& types, Value& state, const Value& signed_block, const Engine& engine, Votes& store, bool upgraded,
                 const std::function<bool(const Value&)>& count_vote, std::optional<size_t> limit) {
    auto& block = signed_block.children[0];
    auto& b = block.children;
    auto slot = get(b[0]), proposer = get(b[1]), current = get(state.children[2]);
    if (slot < current || (slot == current && !upgraded) || !advance_slots(types, state, slot - current)) return false;
    Epoch e{types, state.children};
    if (!verify_block_signature(types, state, signed_block)) return false;
    auto& key = e.validators[proposer].children[0].bytes;
    auto& s = e.s;
    auto& body = b[4].children;
    auto parent = get(s[4].children[0]);
    if (e.gloas && !process_parent_execution_payload(types, state, block)) return false;
    if (!process_block_header(types, state, block) || !process_withdrawals(types, state, body[9])) return false;
    if (e.gloas) {
        if (!process_execution_payload_bid(types, state, body[10], limit)) return false;
    } else if (!process_execution_payload(types, state, b[4], engine, limit)) return false;

    auto reveal = e.signing(root(types.at("Epoch"), number(e.now)), 2, e.now);
    if (!verify_bls_signature(key, reveal, body[0].bytes)) return false;
    auto digest = sha(body[0].bytes);
    auto& mix = s[13].children[e.now % s[13].children.size()].bytes;
    for (size_t i = 0; i < digest.size(); ++i) mix[i] ^= digest[i];
    auto& votes = s[9].children;
    votes.push_back(body[1]);
    auto& eth1 = types.at("Eth1Data");
    auto vote = encode(eth1, body[1]);
    size_t matches = std::ranges::count_if(votes, [&](auto& v) { return encode(eth1, v) == vote; });
    if (matches * 2 > types.at("Eth1DataVotes").limit) s[8] = body[1];

    Votes pending;
    if (!body[6].children.empty()) return false;
    for (auto& v : body[3].children) if (!process_proposer_slashing(types, state, v)) return false;
    for (auto& v : body[4].children) if (!process_attester_slashing(types, state, v, pending)) return false;
    for (auto& v : body[5].children) {
        auto* sink = !count_vote || count_vote(v) ? &pending : nullptr;
        if (!process_attestation(types, state, v, parent, sink)) return false;
    }
    for (auto& v : body[7].children) if (!process_voluntary_exit(types, state, v)) return false;
    for (auto& v : body[e.gloas ? 9 : 10].children)
        if (!process_address_change(types, state, v, types.network.genesis)) return false;
    if (e.gloas) {
        for (auto& v : body[11].children) if (!process_payload_attestation(types, state, v)) return false;
    } else if (!process_requests(types, state, body[12])) return false;
    if (!process_sync_aggregate(types, state, body[8]) ||
        !std::ranges::equal(root(types.at("BeaconState"), state), b[3].bytes)) return false;
    store.accept(pending, e.gloas ? 1 : e.slots);
    return true;
}

bool execution_hash_matches(const Schema& types, const Value& message) {
    auto& e = message.children;
    auto& p = e[0].children;
    EthHeader h;
    auto copy = [](auto& v, auto& field) { std::ranges::copy(v.bytes, field.begin()); };
    copy(p[0], h.parent);
    copy(p[1], h.maker);
    copy(p[2], h.state_root);
    copy(p[3], h.receipts_root);
    copy(p[4], h.bloom);
    copy(p[5], h.prev_randao);
    h.number = get(p[6]);
    h.limit = get(p[7]);
    h.used = get(p[8]);
    h.time = get(p[9]);
    h.extra = p[10].bytes;
    import_bits(h.fee, p[11].bytes.begin(), p[11].bytes.end(), 8, false);
    h.ommers = keccak(list({}));
    std::vector<Data> txs, withdrawals;
    for (auto& tx : p[13].children) {
        if (tx.bytes.empty()) return false;
        txs.push_back(tx.bytes);
    }
    for (auto& w : p[14].children) {
        Data fields;
        for (auto& field : w.children)
            append(fields, field.bytes.size() == 20 ? rlp(field.bytes) : rlp(get(field)));
        withdrawals.push_back(list(fields));
    }
    h.tx_root = transaction_root(txs);
    h.withdrawals_root = transaction_root(withdrawals);
    h.blobs_used = get(p[15]);
    h.excess_blobs = get(p[16]);
    copy(e[4], h.beacon_root);
    Data hashes;
    auto& fields = types.at("ExecutionRequests").fields;
    for (size_t i = 0; i < fields.size(); ++i) if (!e[1].children[i].children.empty()) {
        Data request{static_cast<unsigned char>(i)};
        append(request, encode(*fields[i], e[1].children[i]));
        append(hashes, sha(request));
    }
    h.requests_hash = sha(hashes);
    h.access_hash = keccak(p[17].bytes);
    h.slot = get(p[18]);
    return std::ranges::equal(keccak(write_eth_header(h, EthFork::Amsterdam)), p[12].bytes);
}

bool verify_envelope(const Schema& types, Value& state, const Value& signed_payload, const Engine& engine) {
    Epoch e{types, state.children};
    auto& s = e.s;
    auto& message = signed_payload.children[0];
    auto& envelope = message.children;
    auto& p = envelope[0].children;
    auto& bid = s[43].children;
    auto index = get(envelope[2]), slot = get(s[2]);
    if (index != get(bid[6]) || get(p[7]) != get(bid[5]) || get(p[18]) != slot ||
        envelope[4].bytes != s[4].children[2].bytes || p[5].bytes != bid[3].bytes ||
        p[12].bytes != bid[2].bytes || p[0].bytes != s[24].bytes ||
        get(p[9]) != get(s[0]) + slot * (e.minimal ? 6 : 12) ||
        !std::ranges::equal(root(types.at("ExecutionRequests"), envelope[1]), bid[11].bytes) ||
        root(types.at("Withdrawals"), p[14]) != root(types.at("Withdrawals"), s[44])) return false;
    auto header = s[4];
    header.children[3] = bytes(root(types.at("BeaconState"), state));
    if (!std::ranges::equal(root(types.at("BeaconBlockHeader"), header), envelope[3].bytes)) return false;
    auto& registry = index == UINT64_MAX ? e.validators : s[38].children;
    if (index == UINT64_MAX) index = get(header.children[1]);
    if (index >= registry.size()) return false;
    auto signing = e.signing(root(types.at("ExecutionPayloadEnvelope"), message), 11, e.now);
    return verify_bls_signature(registry[index].children[0].bytes, signing, signed_payload.children[1].bytes) &&
           engine(message);
}

void upgrade(const Schema& types, Value& state) {
    auto& s = state.children;
    s.resize(types.at("BeaconState").fields.size());
    Epoch e{types, s};
    const auto& next = e.gloas ? types.network.gloas : types.network.fulu;
    Value version{{next.begin(), next.end()}, {}};
    s[3].children = {s[3].children[1], version, number(e.now)};
    if (!e.gloas) {
        s[37].bytes.resize(types.at("ProposerLookahead").fixed);
    } else {
        auto header = std::move(s[24].children);
        s[24] = header[12];
        s[39] = number(0);
        s[40].bytes.assign(s[5].children.size()/8, 0xff);
        auto pos = get(s[2]) % s[5].children.size();
        s[40].bytes[pos/8] &= ~(1 << (pos%8));
        for (auto i : {41, 45}) {
            auto& t = *types.at("BeaconState").fields[i];
            s[i] = decode(t, Data(t.fixed));
        }
        auto& requests = types.at("ExecutionRequests");
        auto empty = root(requests, {{}, Values(requests.fields.size())});
        s[43].children = {header[0], s[4].children[2], header[12], header[5], Value{Data(20), {}},
                          header[7], number(UINT64_MAX), s[4].children[0], number(0), number(0), {}, bytes(empty)};
        auto& builders = s[38].children;
        Values pending;
        for (auto& deposit : s[34].children) {
            auto& d = deposit.children;
            if (d[1].bytes[0] == 0xb0) {
                auto it = by_key(builders, d[0]);
                if (it != builders.end()) {
                    auto& balance = it->children[3];
                    put(balance, get(balance) + get(d[2]));
                    continue;
                }
                if (e.valid_deposit(d, 3)) {
                    builders.push_back(new_builder(d, get(d[4]) / e.slots));
                    continue;
                }
                if (by_key(e.validators, d[0]) == e.validators.end() &&
                    !std::ranges::any_of(pending, [&](auto& p) {
                        return p.children[0].bytes == d[0].bytes && e.valid_deposit(p.children, 3);
                    })) continue;
            }
            pending.push_back(std::move(deposit));
        }
        s[34].children = std::move(pending);
    }
    for (auto ahead : {0, 1}) e.committees(false, e.gloas, ahead);
}
}
