// The state is written beside the voting. A decision never waits for it or fails with it.
{
    auto begin = [&](const char* name) {
        auto one = seat;
        one.directory = dir / name;
        if (!fs::create_directory(one.directory) || !one.initialize({})) throw std::runtime_error("no directory");
        return one;
    };
    auto enter = [&](const ProfileVoter& voter, unsigned from, unsigned to) {
        for (unsigned i = from; i <= to; ++i)
            if (!voter.enter_commit(view_of(i) - 1, commits[i], blocks[i])) return false;
        return true;
    };
    // A voter of its own, whose end waits for its save.
    auto fresh = [&](const RoundOne& one, unsigned from, unsigned to) { return enter(ProfileVoter(one, chain), from, to); };
    auto saved_in = [&](const fs::path& file) -> uint64_t {
        uint64_t height{};
        bool compact{};
        return read_validator_state(file, height, compact) && compact ? height : 0;
    };
    auto parts = [&](const RoundOne& one) { // Files that a cut write left.
        return std::ranges::count_if(fs::directory_iterator(one.directory), [](const auto& entry) {
            return entry.path().filename().string().starts_with("confirmed.chk.") && entry.path().extension() != ".hold";
        });
    };
    for (bool killed : {false, true}) {
        const auto one = begin(killed ? "save-killed" : "save-held");
        const auto file = one.directory / "confirmed.chk", hold = one.directory / "confirmed.chk.hold";
        CHECK(fresh(one, 1, 1) && saved_in(file) == 1);
        std::ofstream(hold).put('1');
        CHECK(!setenv("N42_TEST_HOLD_WRITE", "confirmed.chk", 1));
        auto held = [&] {
            const ProfileVoter voter(one, chain);
            // The save of block 2 stands still in the middle of its file, and the blocks go on.
            bool ok = enter(voter, 2, 40);
            for (int i = 0; i < 5000 && !parts(one); ++i) usleep(1000);
            ok = ok && parts(one) == 1 && saved_in(file) == 1 && voter.recover()->block == hashes[40];
            if (killed) kill(getpid(), SIGKILL);
            fs::remove(hold);
            return ok;
        };
        if (killed) {
            const auto child = fork();
            if (!child) _exit(held());
            int status = 0;
            CHECK(waitpid(child, &status, 0) == child && WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
            CHECK(fs::remove(hold));
        } else CHECK(held());
        CHECK(!unsetenv("N42_TEST_HOLD_WRITE"));
        // A clean end waited for the whole file. After a kill the older one stands. Both lead to the same tip.
        CHECK(saved_in(file) == (killed ? 1 : 2) && parts(one) == killed);
        if (killed) {
            // A start removes that part and those of the RPC saves, and nothing else.
            const std::vector<std::string> cut{"rpc-0.chk.aB3xYz", "rpc-1.chk.000000"}, kept{
                "round1.aB3xYz", "decision-1.aB3xYz", "prepare-1.aB3xYz", "body-1.aB3xYz", "peer.chk.aB3xYz",
                "confirmed.chk.aB3xY", "confirmed.chk.aB3xYz1", "confirmed.chk.aB3-Yz", "rpc-0.chk", "rpc-2.chk.aB3xYz"};
            for (const auto& names : {cut, kept}) for (const auto& name : names) std::ofstream(one.directory / name).put('1');
            fs::create_directory(one.directory / "confirmed.chk.folder");
            const auto files = std::distance(fs::directory_iterator(one.directory), fs::directory_iterator());
            one.remove_cut_saves();
            CHECK(std::distance(fs::directory_iterator(one.directory), fs::directory_iterator()) == files - 3);
            for (const auto& name : cut) CHECK(!fs::exists(one.directory / name));
            for (const auto& name : kept) CHECK(fs::remove(one.directory / name));
            CHECK(fs::remove(one.directory / "confirmed.chk.folder") && !parts(one) && saved_in(file) == 1);
        }
        CHECK(fresh(one, 41, 41));
        CHECK(saved_in(file) == 41 && ProfileVoter(one, chain).recover()->block == hashes[41]);
    }
    {
        // Nothing can replace a directory, so each save fails. The voter goes on and tries again at the next turn.
        const auto one = begin("save-failed");
        CHECK(fs::create_directory(one.directory / "confirmed.chk"));
        std::ostringstream log;
        const auto previous = std::cerr.rdbuf(log.rdbuf());
        bool ok = fresh(one, 1, 1);
        {
            const ProfileVoter voter(one, chain);
            ok = ok && enter(voter, 2, 100) && voter.recover()->block == hashes[100];
        }
        std::cerr.rdbuf(previous);
        const auto text = log.str();
        size_t failures = 0;
        for (size_t at = 0; (at = text.find("Cannot save the state of height ", at)) != std::string::npos; ++at) ++failures;
        CHECK(ok && failures >= 3 && !parts(one));
        CHECK(fs::remove(one.directory / "confirmed.chk") && fresh(one, 101, 101));
        CHECK(saved_in(one.directory / "confirmed.chk") >= 100);
        // A decision that isn't on the disk still stops the voter.
        CHECK(!setenv("N42_TEST_FAIL_DIR_SYNC", "decision-102", 1));
        CHECK(!fresh(one, 102, 102) && !unsetenv("N42_TEST_FAIL_DIR_SYNC"));
        CHECK(ProfileVoter(one, chain).recover()->block == hashes[101]);
    }
    {
        // The second save, for RPC, goes the same way.
        const auto one = begin("save-rpc");
        const auto file = one.directory / "rpc-1.chk", hold = one.directory / "rpc-1.chk.hold";
        std::ofstream(hold).put('1');
        CHECK(!setenv("N42_TEST_HOLD_WRITE", "rpc-1.chk", 1));
        std::ostringstream log;
        const auto previous = std::cerr.rdbuf(log.rdbuf());
        bool ok = true;
        {
            ProfileVoter voter(one, chain);
            auto& rpc = voter.enable_rpc({2, 1}, [] {});
            ok = enter(voter, 1, 5) && !saved_in(file) && rpc.ready &&
                rpc.answer(R"({"id":1,"method":"eth_blockNumber","params":[]})").find("\"0x5\"") != std::string::npos;
            fs::remove(hold);
        }
        std::cerr.rdbuf(previous);
        CHECK(!unsetenv("N42_TEST_HOLD_WRITE"));
        CHECK(ok && saved_in(file) == 2 && log.str().find("No RPC checkpoint at height 4") != std::string::npos);
        ProfileVoter again(one, chain);
        auto& rpc = again.enable_rpc({2, 1}, [] {});
        for (int i = 0; i < 5000 && !rpc.ready; ++i) usleep(1000);
        CHECK(rpc.ready && enter(again, 6, 6) &&
              rpc.answer(R"({"id":1,"method":"eth_blockNumber","params":[]})").find("\"0x6\"") != std::string::npos);
    }
}
