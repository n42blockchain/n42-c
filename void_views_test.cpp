#include "void_views.hpp"
#include <boost/json.hpp>
#include <fstream>
#include <iostream>
#include <unistd.h>

using namespace n42;
#define CHECK(x) do { if (!(x)) { std::cerr << "Failed line " << __LINE__ << '\n'; return 1; } } while (0)
int main(int argc, char** argv) {
    if (argc == 2) {
        std::ifstream in(argv[1]);
        auto fixture = boost::json::parse(in);
        for (auto& s : fixture.at("setting").at("good").as_array())
            CHECK(VoidViews::parse(s.as_string()).value().value() == s.as_string());
        for (auto& s : fixture.at("setting").at("bad").as_array())
            CHECK(!VoidViews::parse(s.as_string()));
        auto range = VoidViews::parse(fixture.at("setting").at("good").at(0).as_string()).value();
        for (auto& row : fixture.at("views").as_array())
            CHECK(range.contains(row.at("view").to_number<uint64_t>()) == row.at("void").as_bool());
    }
    std::string flag = "7:0x" + std::string(64, 'a') + ":10:20";
    CHECK(!VoidViews::parse(flag + "x"));
    CHECK(!VoidViews::parse(flag.substr(0, flag.size()-2) + "18446744073709551615"));
    auto dir = std::filesystem::temp_directory_path() / ("n42-void-" + std::to_string(getpid()));
    CHECK(std::filesystem::create_directory(dir));
    CHECK(load_void_views(dir, flag) && void_views && save_void_views(dir));
    void_views.reset();
    CHECK(load_void_views(dir, {}) && void_views && void_views->value() == flag);
    Header h{};
    h.number = 7;
    h.view = 10;
    CHECK(!void_views->accepts(h));
    h.hash = void_views->hash;
    CHECK(void_views->accepts(h));
    auto contradiction = *void_views;
    h.view = 11;
    CHECK(!contradiction.accepts(h) && contradiction.wrong);
    h.number = 8;
    h.hash = {};
    h.view = 21;
    CHECK(!void_views->accepts(h));
    h.parent = void_views->hash;
    CHECK(void_views->accepts(h));
    h.view = 20;
    CHECK(!void_views->accepts(h));
    h.view = 21;
    h.qc = Certificate{11, {}, 4};
    CHECK(!void_views->accepts(h));
    CHECK(void_views->accepts(Certificate{10, h.parent, 4}));
    CHECK(!void_views->accepts(Certificate{9, h.parent, 4}) && void_views->wrong);
    CHECK(!load_void_views(dir, flag + "1"));
    std::ofstream(dir / "void-views", std::ios::app) << "x";
    CHECK(!load_void_views(dir, flag));
    std::filesystem::remove_all(dir);
}
