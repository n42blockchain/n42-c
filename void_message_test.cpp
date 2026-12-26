#include "void_views.hpp"
#include <boost/endian/conversion.hpp>
#include <boost/json.hpp>
#include <fstream>
#include <iostream>

using namespace n42;
using namespace n42::codec;
using namespace boost::endian;

static void field(Data& out, Bytes bytes) {
    out.resize(out.size() + 4);
    store_little_u32(out.data() + out.size() - 4, bytes.size());
    append(out, bytes);
}

// Only the wire layout matters. The filter runs before signature verification.
static Data message(const boost::json::object& row) {
    auto value = [&](const char* key) -> uint64_t {
        auto n = row.if_contains(key);
        return n ? n->to_number<uint64_t>() : 0;
    };
    auto proof = [&](const char* key) {
        Data qc(value(key) ? 151 : 52);
        store_little_u64(qc.data(), value(key));
        qc[8] = 32;
        return qc;
    };
    Data tc;
    if (value("tc")) {
        tc.resize(8);
        store_little_u64(tc.data(), value("tc"));
        field(tc, Data(96));
        field(tc, Data{4, 0, 15});
        field(tc, proof("tc_high_qc"));
    }
    auto kind = row.at("kind").as_string();
    Data out(13);
    out[0] = kind == "proposal" ? 1 : kind == "vote" ? 2 : kind == "commit_vote" ? 3 :
             kind == "prepare_qc" ? 4 : kind == "timeout" ? 5 : kind == "new_view" ? 6 : 7;
    store_little_u64(out.data() + 5, value("view"));
    if (out[0] == 5) field(out, proof("high_qc"));
    else if (out[0] == 6) field(out, tc);
    else field(out, Hash{});
    if (out[0] == 1) field(out, proof("justify"));
    if (out[0] == 4 || out[0] == 7) field(out, proof("qc"));
    else {
        out.resize(out.size() + 4);
        field(out, Data(96));
        if (out[0] == 1) {
            field(out, value("prepared") ? proof("prepared") : Data{});
            field(out, Hash{});
        } else if (out[0] != 6) field(out, tc);
    }
    store_little_u32(out.data() + 1, out.size() - 5);
    return out;
}

int main(int argc, char** argv) {
    auto attached = message({{"kind","proposal"},{"view",25},{"justify",21},{"prepared",11}});
    if (refuses_message(attached)) return 1;
    auto& range = void_views.emplace();
    range.after = 10;
    range.through = 20;
    if (!refuses_message(attached) ||
        !refuses_message(message({{"kind","timeout"},{"view",11},{"high_qc",10},{"tc",10},{"tc_high_qc",20}})) ||
        !refuses_message(message({{"kind","commit_vote"},{"view",21},{"tc",20},{"tc_high_qc",11}})) ||
        refuses_message(message({{"kind","new_view"},{"view",20},{"tc",19},{"tc_high_qc",10}}))) return 1;
    if (argc == 1) return 0;
    std::ifstream input(argv[1]);
    auto fixtures = boost::json::parse(input);
    range.after = fixtures.at("L").to_number<uint64_t>();
    range.through = fixtures.at("F").to_number<uint64_t>();
    const auto& rows = fixtures.at("messages").as_array();
    for (const auto& row : rows) {
        if (refuses_message(message(row.as_object())) != row.at("refused").as_bool()) {
            std::cerr << row.at("name") << '\n';
            return 1;
        }
    }
    std::cout << "Verified " << rows.size() << " void-view messages\n";
    return rows.empty();
}
