#include "json_input.hpp"
#include "recording.hpp"
#ifdef N42_WITH_VM
#include "vm_block.hpp"
#include "checkpoint.hpp"
#include <csignal>
#include <cstdio>
#include <fcntl.h>
#include <map>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>
#endif
#include <boost/json.hpp>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>

using namespace n42;
using namespace n42::codec;

constexpr auto contracts_head = "0xc97b14849f0dca9b63ac411531ca65ce66d620a233c766dfd5ce1d67b516499a";

#ifdef N42_WITH_VM
static bool export_requests(const char* cli, const std::filesystem::path& dir, std::string head,
                            const std::vector<Hash>& roots) {
    namespace fs = std::filesystem;
    auto temp = fs::temp_directory_path() / ("n42-export-" + std::to_string(getpid()));
    if (!fs::create_directory(temp)) return false;
    auto path = temp / "state";
    auto genesis = dir / "requests-genesis.json";
    auto recording = dir / "requests.txt";
    auto prefix = temp / "prefix";
    auto resumed = temp / "resumed";
    auto checkpoints = temp / "checkpoints";
    bool suffix = false;
    bool read_only = false;
    bool from_stdin = false;
    const char* fail_sync = nullptr;
    int batch[2] = {-1, -1};
    auto run = [&](int expected, const char* height = nullptr, bool incremental = false, rlim_t max_size = 0) {
        auto pid = fork();
        if (pid == 0) {
            if (fail_sync && setenv("N42_TEST_FAIL_DIR_SYNC", fail_sync, 1)) _exit(127);
            if (max_size) {
                signal(SIGXFSZ, SIG_IGN);
                rlimit limit{max_size, max_size};
                if (setrlimit(RLIMIT_FSIZE, &limit)) _exit(127);
            }
            if ((height || incremental) && !std::freopen((temp / "result").c_str(), "w", stdout)) _exit(127);
            if (from_stdin && !std::freopen((temp / "error").c_str(), "w", stderr)) _exit(127);
            if (from_stdin) {
                if (batch[0] >= 0) {
                    close(batch[1]);
                    if (dup2(batch[0], STDIN_FILENO) < 0) _exit(127);
                    close(batch[0]);
                    alarm(5); // Bound tests that keep the producer open.
                } else if (!std::freopen(recording.c_str(), "r", stdin)) _exit(127);
            }
            if (incremental) {
                execl(fail_sync ? FAIL_SYNC_CLI : cli, cli, suffix ? "checkpoint-suffix" : "checkpoint-recording", genesis.c_str(),
                      from_stdin ? "-" : recording.c_str(), head.c_str(), checkpoints.c_str(), height, nullptr);
                _exit(127);
            }
            if (height) {
                execl(cli, cli, suffix ? "resume-suffix" : "resume-recording", genesis.c_str(),
                      from_stdin ? "-" : recording.c_str(), head.c_str(), prefix.c_str(), height,
                      read_only ? nullptr : resumed.c_str(), nullptr);
                _exit(127);
            }
            execl(cli, cli, "execute-recording", genesis.c_str(),
                  recording.c_str(), head.c_str(), path.c_str(), nullptr);
            _exit(127);
        }
        int status;
        return pid > 0 && waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == expected;
    };
    auto full_head = head;
    auto short_chain = temp / "short";
    {
        std::ifstream input(recording);
        std::ofstream output(short_chain);
        unsigned blocks = 0;
        for (std::string line; std::getline(input, line);) {
            if (line.starts_with("block ")) {
                if (++blocks == 7) break;
                head = "0x" + line.substr(6, 64);
            }
            output << line << '\n';
        }
    }
    recording = short_chain;
    bool ok = run(0);
    if (ok) fs::rename(path, prefix);
    recording = dir / "requests.txt";
    head = full_head;
    auto bytes = [](const fs::path& file) {
        std::ifstream input(file, std::ios::binary);
        return std::string(std::istreambuf_iterator<char>(input), {});
    };
    ok = ok && run(0) && load_checkpoint(path, roots).has_value() &&
         run(1, "2") && run(1, "7") && !fs::exists(resumed) &&
         run(0, "5") && bytes(resumed) == bytes(path);
    std::istringstream input(bytes(recording));
    std::string headers, tail, block5;
    unsigned number = 0;
    for (std::string line; std::getline(input, line);) {
        if (line.starts_with("block ")) ++number;
        if (number == 5) block5 += line + '\n';
        if (number > 5) tail += line + '\n';
        else if (line.starts_with("block ")) headers += line + '\n';
    }
    recording = temp / "suffix";
    std::ofstream(recording) << headers << tail;
    fs::remove(resumed);
    ok = ok && run(1, "5");
    suffix = true;
    read_only = true;
    ok = ok && run(0, "5") && !fs::exists(resumed);
    auto report = bytes(temp / "result");
    from_stdin = true;
    ok = ok && run(0, "5") && bytes(temp / "result") == report && !fs::exists(resumed);
    from_stdin = false;
    read_only = false;
    ok = ok && run(0, "5") && bytes(temp / "result") == report && bytes(resumed) == bytes(path) &&
         boost::json::parse(bytes(temp / "result")).as_object().at("transactions").as_int64() == 5;
    head.back() = '7';
    ok = ok && run(1, "5") && bytes(resumed) == bytes(path);
    head = full_head;
    std::ofstream(recording) << headers << tail.substr(tail.find("reward "));
    ok = ok && run(1, "5") && bytes(resumed) == bytes(path);
    std::ofstream(recording) << headers << tail.substr(0, tail.find("tx ")) << tail.substr(tail.find("reward "));
    ok = ok && run(1, "5") && bytes(resumed) == bytes(path);
    suffix = false;
    recording = dir / "requests.txt";
    head.back() = '7';
    ok = ok && run(1, "5") && bytes(resumed) == bytes(path);
    fs::create_directory(checkpoints);
    ok = ok && run(1, nullptr, true) && fs::is_empty(checkpoints);
    head = full_head;
    auto last = checkpoints / "6.chk";
    fs::create_directory(last);
    ok = ok && run(1, nullptr, true) && bytes(checkpoints / "5.chk") == bytes(prefix);
    fs::remove(last);
    prefix = checkpoints / "5.chk";
    fs::remove(resumed);
    ok = ok && run(0, "5") && bytes(resumed) == bytes(path) &&
         run(0, nullptr, true) && bytes(last) == bytes(path) && !fs::exists(checkpoints / "7.chk");
    for (size_t i = 1; i < roots.size(); ++i)
        ok = ok && load_checkpoint(checkpoints / (std::to_string(i) + ".chk"),
                                   std::span(roots).first(i + 1)).has_value();
    fs::remove(resumed);
    prefix = checkpoints;
    auto history = checkpoints / "headers.txt";
    auto verified = headers + tail.substr(0, tail.find('\n') + 1);
    recording = temp / "suffix";
    std::ofstream(recording) << tail;
    suffix = true;
    ok = ok && bytes(history) == verified && run(0, "5") && bytes(resumed) == bytes(path);
    ok = ok && run(1, "5", true) && bytes(history) == verified;
    fs::remove(last);
    std::ofstream(history) << headers;
    head.back() = '7';
    ok = ok && run(1, "5", true) && !fs::exists(last) && bytes(history) == headers;
    head = full_head;
    fs::create_directory(last);
    ok = ok && run(1, "5", true) && bytes(history) == headers;
    fs::remove(last);
    ok = ok && run(0, "5", true) && bytes(last) == bytes(path) && bytes(history) == verified &&
         !fs::exists(checkpoints / "7.chk") &&
         boost::json::parse(bytes(temp / "result")).as_object().at("checkedBlocks").as_int64() == 1;
    ok = ok && run(1, "auto", true) && bytes(history) == verified;
    fs::remove(last);
    auto damaged_headers = headers;
    damaged_headers[6] = headers[6] == '0' ? '1' : '0';
    std::ofstream(history) << damaged_headers;
    ok = ok && run(1, "auto", true) && !fs::exists(last) && bytes(history) == damaged_headers;
    std::ofstream(history) << headers;
    fs::rename(checkpoints / "5.chk", temp / "saved");
    ok = ok && run(1, "auto", true) && !fs::exists(last) && bytes(history) == headers;
    std::ofstream(resumed) << "keep";
    ok = ok && run(1, "auto") && bytes(resumed) == "keep";
    read_only = true;
    ok = ok && run(1, "auto");
    fs::rename(temp / "saved", checkpoints / "5.chk");
    auto before = bytes(checkpoints / "5.chk");
    ok = ok && run(0, "auto") && bytes(temp / "result") == report && bytes(resumed) == "keep" &&
         bytes(checkpoints / "5.chk") == before && !fs::exists(last) && bytes(history) == headers;
    from_stdin = true;
    ok = ok && run(0, "auto") && bytes(temp / "result") == report;
    std::ofstream(recording) << tail.substr(0, tail.find("block ", 1));
    ok = ok && run(1, "auto") && bytes(temp / "result").empty();
    std::ofstream(recording) << tail;
    auto close_batch = [&] {
        for (auto& fd : batch) {
            if (fd >= 0) close(fd);
            fd = -1;
        }
    };
    // A nonblocking read after the last batch returns EAGAIN until the writer closes.
    auto feed_pipe = [&](std::string_view data, bool finish) {
        ok = ok && pipe(batch) == 0 && fcntl(batch[0], F_SETFL, O_NONBLOCK) == 0 &&
             fcntl(batch[1], F_SETFL, O_NONBLOCK) == 0;
        while (ok && !data.empty()) {
            auto chunk = data.substr(0, 317);
            ok = write(batch[1], chunk.data(), chunk.size()) == ssize_t(chunk.size());
            data.remove_prefix(chunk.size());
        }
        if (finish && ok) {
            close(batch[1]);
            batch[1] = -1;
        }
    };
    auto replay_pipe = [&](std::string_view data, const char* height, bool retry, bool extend = false) {
        feed_pipe(data, retry);
        ok = ok && run(retry ? 0 : 1, height, extend) && (retry || bytes(temp / "result").empty()) &&
             bytes(checkpoints / "5.chk") == before;
        if (!extend || !retry) ok = ok && !fs::exists(last) && bytes(history) == headers;
        close_batch();
    };
    replay_pipe(tail, "auto", false);
    replay_pipe(tail, "auto", true);
    ok = ok && bytes(temp / "result") == report;

    auto bad = tail.substr(0, tail.find('\n') + 1);
    bad[6] = bad[6] == '0' ? '1' : '0';
    ok = ok && pipe(batch) == 0 && write(batch[1], bad.data(), bad.size()) == ssize_t(bad.size()) &&
         run(1, "auto") && bytes(temp / "result").empty();
    close_batch();
    head.back() = '7';
    ok = ok && run(1, "auto") && bytes(temp / "result").empty() &&
         bytes(checkpoints / "5.chk") == before && !fs::exists(last) && bytes(history) == headers;
    head = full_head;
    read_only = false;
    auto source = bytes(checkpoints / "4.chk");
    auto longer_tail = block5 + tail;
    replay_pipe(longer_tail, "4", false);
    ok = ok && bytes(resumed) == "keep";
    replay_pipe(longer_tail, "4", true);
    ok = ok && bytes(checkpoints / "4.chk") == source && bytes(resumed) == bytes(path) &&
         boost::json::parse(bytes(temp / "result")).as_object().at("checkedBlocks").as_int64() == 2;
    fs::remove(resumed);
    from_stdin = false;
    ok = ok && run(0, "auto") && bytes(resumed) == bytes(path) && !fs::exists(last) &&
         bytes(history) == headers &&
         boost::json::parse(bytes(temp / "result")).as_object().at("resumedHeight").as_int64() == 5;
    ok = ok && run(0, "auto", true) && bytes(last) == bytes(path) && bytes(history) == verified &&
         boost::json::parse(bytes(temp / "result")).as_object().at("resumedHeight").as_int64() == 5;
    fs::remove(last);
    std::ofstream(history) << headers;
    from_stdin = true;
    replay_pipe(tail, "5", false, true);
    replay_pipe(tail, "auto", true, true);
    ok = ok && bytes(temp / "result") == report && bytes(last) == bytes(path) && bytes(history) == verified;

    // Fail the second save after a clean EOF. Only the header cache sets the retry height.
    auto fifth = checkpoints / "5.chk";
    auto four_headers = headers.substr(0, headers.rfind("block "));
    std::ofstream(history) << four_headers;
    fs::remove(fifth);
    fs::remove(last);
    fs::create_directory(last);
    feed_pipe(longer_tail, true);
    ok = ok && run(1, "auto", true) && bytes(temp / "result").empty() &&
         bytes(history) == four_headers && bytes(checkpoints / "4.chk") == source && bytes(fifth) == before;
    close_batch();
    auto error = bytes(temp / "error");
    fs::remove(last);
    std::ofstream(fifth) << "damaged";
    auto retry_from_four = [&] {
        feed_pipe(longer_tail, true);
        ok = ok && run(0, "auto", true) && bytes(history) == verified && bytes(checkpoints / "4.chk") == source &&
             bytes(fifth) == before && bytes(last) == bytes(path) && !fs::exists(checkpoints / "7.chk") &&
             boost::json::parse(bytes(temp / "result")).as_object().at("resumedHeight").as_int64() == 4;
        close_batch();
    };
    retry_from_four();
    ok = ok && error.find("height 6") != std::string::npos && error.find("block 5") != std::string::npos;

    // The renamed checkpoint is visible, but headers still select height 4.
    std::ofstream(history) << four_headers;
    fs::remove(fifth);
    fs::remove(last);
    feed_pipe(longer_tail, true);
    fail_sync = "6.chk";
    ok = ok && run(1, "auto", true) && bytes(temp / "result").empty() &&
         bytes(history) == four_headers && bytes(fifth) == before && bytes(last) == bytes(path);
    fail_sync = nullptr;
    close_batch();
    error = bytes(temp / "error");
    // A visible 5.chk does not permit skipping block 5 on retry.
    feed_pipe(tail, true);
    ok = ok && run(1, "auto", true) && bytes(temp / "result").empty() &&
         bytes(history) == four_headers && bytes(checkpoints / "4.chk") == source &&
         bytes(fifth) == before && bytes(last) == bytes(path) && !fs::exists(checkpoints / "7.chk");
    close_batch();
    auto skipped = bytes(temp / "error");
    std::ofstream(last) << "damaged";
    retry_from_four();
    ok = ok && skipped.find("Suffix must start at block 5") != std::string::npos;
    ok = ok && error.find("Replaced execution checkpoint at height 6 but directory sync failed") != std::string::npos &&
         error.find("block 5") != std::string::npos;

    // Both checkpoints fit, but the new header file is one byte over the limit.
    std::ofstream(history) << four_headers;
    fs::remove(fifth);
    fs::remove(last);
    feed_pipe(longer_tail, true);
    ok = ok && run(1, "auto", true, verified.size() - 1) && bytes(temp / "result").empty() &&
         bytes(history) == four_headers && bytes(fifth) == before && bytes(last) == bytes(path);
    close_batch();
    error = bytes(temp / "error");
    retry_from_four();
    ok = ok && error.find("headers.txt still ends at height 4") != std::string::npos &&
         error.find("block 5") != std::string::npos;

    // Rename succeeded but the directory sync failed. Retry only the unconfirmed tip.
    std::ofstream(history) << four_headers;
    fs::remove(fifth);
    fs::remove(last);
    feed_pipe(longer_tail, true);
    fail_sync = "headers.txt";
    ok = ok && run(1, "auto", true) && bytes(temp / "result").empty() &&
         bytes(history) == verified && bytes(fifth) == before && bytes(last) == bytes(path);
    fail_sync = nullptr;
    close_batch();
    error = bytes(temp / "error");
    // The visible history now confirms block 6, even for a read-only retry.
    read_only = true;
    for (bool extend : {true, false}) {
        feed_pipe(tail, true);
        ok = ok && run(1, "auto", extend) && bytes(temp / "result").empty() &&
             bytes(temp / "error").find("Suffix must start at block 7") != std::string::npos &&
             bytes(history) == verified && bytes(checkpoints / "4.chk") == source &&
             bytes(fifth) == before && bytes(last) == bytes(path) && !fs::exists(checkpoints / "7.chk");
        close_batch();
    }
    read_only = false;
    feed_pipe(tail.substr(tail.find("block ", 1)), true);
    ok = ok && run(0, "auto", true) && bytes(history) == verified && bytes(last) == bytes(path) &&
         !fs::exists(checkpoints / "7.chk") &&
         boost::json::parse(bytes(temp / "result")).as_object().at("resumedHeight").as_int64() == 6;
    close_batch();
    // Model the other crash outcome with both newer checkpoints still intact.
    std::ofstream(history) << four_headers;
    read_only = true;
    auto fourth = checkpoints / "4.chk";
    std::ofstream(fourth, std::ios::app) << "bad";
    const std::string retry_full = "Retry with resume-recording from block 1 using auto\n";
    const std::string retry_repair = "Retry with checkpoint-recording from block 1 using auto\n";
    for (bool extend : {false, true}) {
        feed_pipe(longer_tail, true);
        ok = ok && run(1, "auto", extend) && bytes(temp / "result").empty() &&
             bytes(temp / "error") == "Cannot verify execution checkpoint at height 4\n" + (extend ? retry_repair : retry_full) &&
             bytes(history) == four_headers && bytes(fourth) == source + "bad" &&
             bytes(fifth) == before && bytes(last) == bytes(path) && !fs::exists(checkpoints / "7.chk");
        close_batch();
    }
    std::ofstream(fourth, std::ios::binary) << source;
    feed_pipe(longer_tail, true);
    ok = ok && run(0, "auto") && bytes(history) == four_headers &&
         bytes(fifth) == before && bytes(last) == bytes(path) &&
         boost::json::parse(bytes(temp / "result")).as_object().at("resumedHeight").as_int64() == 4;
    close_batch();
    read_only = false;
    retry_from_four();
    ok = ok && error.find("If headers.txt ends at height 4, retry from block 5 with auto") != std::string::npos;
    ok = ok && error.find("directory sync failed") != std::string::npos &&
         error.find("height 6") != std::string::npos && error.find("block 7") != std::string::npos;
    from_stdin = false;
    std::ofstream(resumed) << "keep";
    ok = ok && run(1, "auto") && bytes(resumed) == "keep" && bytes(history) == verified;
    std::ofstream(history) << headers.substr(headers.find('\n') + 1);
    ok = ok && run(1, "5") && bytes(resumed) == "keep";
    auto altered = verified;
    altered[6] = verified[6] == '0' ? '1' : '0';
    std::ofstream(history) << altered;
    ok = ok && run(1, "5") && bytes(resumed) == "keep";
    suffix = false;
    recording = dir / "requests.txt";
    auto recover = [&](int height, bool incremental = false) {
        fs::remove(resumed);
        if (!run(0, "auto", incremental) || bytes(incremental ? last : resumed) != bytes(path)) return false;
        auto result = boost::json::parse(bytes(temp / "result")).as_object();
        return result.at("resumedHeight").as_int64() == height &&
               result.at("checkedBlocks").as_int64() == 6 - height;
    };
    fs::remove(history);
    fs::create_directory(history);
    ok = ok && run(1, "auto", true) && bytes(last) == bytes(path);
    fs::remove(history);
    ok = ok && recover(6, true) && bytes(history) == verified && recover(6);
    if (ok) fs::resize_file(last, 1);
    ok = ok && recover(5);
    const auto height_five_report = bytes(temp / "result");
    prefix = checkpoints / "5.chk";
    fs::remove(resumed);
    std::ofstream(prefix, std::ios::app) << "bad";
    ok = ok && run(1, "5") && !fs::exists(resumed);
    prefix = checkpoints;
    ok = ok && recover(4);
    const auto height_four_report = bytes(temp / "result");
    fs::remove(resumed);
    head.back() = '7';
    auto damaged = bytes(fifth);
    ok = ok && run(1, "auto") && !fs::exists(resumed) &&
         run(1, "auto", true) && bytes(fifth) == damaged && fs::file_size(last) == 1;
    head = full_head;
    fs::remove(last);
    fs::create_directory(last);
    ok = ok && run(1, "auto", true) && bytes(fifth) == bytes(temp / "prefix");
    fs::remove(last);
    ok = ok && recover(5, true) && recover(6, true) && !fs::exists(checkpoints / "7.chk");
    if (ok) fs::resize_file(last, 1);
    fs::remove(fifth);
    ok = ok && recover(4, true) && bytes(fifth) == bytes(temp / "prefix");
    auto cache = [&] {
        std::map<fs::path, std::string> files;
        for (const auto& entry : fs::directory_iterator(checkpoints))
            files.emplace(entry.path(), bytes(entry.path()));
        return files;
    };
    // The full recording supplies the missing headers even when the suffix cannot.
    ok = ok && fs::remove(history) && recover(6) && !fs::exists(history);
    const auto height_six_report = bytes(temp / "result");
    from_stdin = true;
    read_only = true;
    auto retry_with_full = [&](std::string explicit_error, std::string auto_error, bool repair = false) {
        auto original = cache();
        const auto& retry = repair ? retry_repair : retry_full;
        suffix = true;
        for (const char* height : {"auto", "6"}) {
            feed_pipe(tail.substr(tail.find("block ", 1)), true);
            const auto& expected = std::string_view(height) == "auto" ? auto_error : explicit_error;
            ok = ok && run(1, height, repair) && bytes(temp / "result").empty() &&
                 bytes(temp / "error") == expected + retry && cache() == original;
            close_batch();
        }
        suffix = false;
        feed_pipe(bytes(recording), true);
        if (repair) original[history] = verified;
        ok = ok && run(0, "auto", repair) && bytes(temp / "result") == height_six_report &&
             bytes(temp / "error").empty() && cache() == original;
        close_batch();
    };
    retry_with_full("Cannot open headers.txt\n", "Cannot open headers.txt\n");
    retry_with_full("Cannot open headers.txt\n", "Cannot open headers.txt\n", true);
    std::ofstream(history) << "";
    const std::string missing = "Missing checkpoint headers\n";
    retry_with_full(missing, missing);
    retry_with_full(missing, missing, true);
    std::ofstream(history) << headers;
    const std::string invalid = "Invalid recording, genesis or expected head\n";
    retry_with_full(missing, invalid + "Suffix must start at block 6\n");
    std::ofstream(history) << verified.substr(0, headers.size() + 12);
    const std::string bad_sixth = "Cannot verify headers.txt at height 6\n";
    retry_with_full(bad_sixth, bad_sixth);
    retry_with_full(bad_sixth, bad_sixth, true);
    std::ofstream(history) << damaged_headers << verified.substr(headers.size());
    const std::string bad_first = "Cannot verify headers.txt at height 1\n";
    retry_with_full(bad_first, bad_first);
    const auto sixth_row = verified.substr(headers.size());
    std::ofstream(history) << four_headers << sixth_row << headers.substr(four_headers.size());
    const std::string swapped = "Cannot verify headers.txt at height 5: found block 6\n";
    retry_with_full(swapped, swapped);
    retry_with_full(swapped, swapped, true);
    std::ofstream(history) << headers << headers.substr(four_headers.size());
    const std::string duplicate = "Cannot verify headers.txt at height 6: found block 5\n";
    retry_with_full(duplicate, duplicate);
    retry_with_full(duplicate, duplicate, true);
    read_only = false;
    // Recover stale headers and a damaged checkpoint range from full standard input.
    std::ofstream(history) << four_headers;
    for (const auto& file : {fourth, fifth, last}) std::ofstream(file) << "bad";
    const auto original = cache();
    const auto full = bytes(recording);
    std::ofstream(resumed) << "keep";
    auto reject = [&](std::string_view data, bool finish, const char* height, bool incremental = false) {
        feed_pipe(data, finish);
        std::string error = finish ? "Invalid recording, genesis or expected head\n"
                                   : "Cannot read recording from standard input\n";
        if (!finish && !incremental) error += "Retry the full recording from block 1\n";
        ok = ok && run(1, height, incremental) && bytes(temp / "result").empty() &&
             bytes(temp / "error") == error && cache() == original && bytes(resumed) == "keep";
        close_batch();
    };
    const auto truncated = full.substr(0, full.rfind("reward "));
    for (bool incremental : {true, false}) {
        reject(full, false, "auto", incremental);
        head.back() = '7';
        reject(full, true, "auto", incremental);
        head = full_head;
        reject(truncated, true, "auto", incremental);
    }
    feed_pipe(full, true);
    ok = ok && recover(3) && cache() == original;
    close_batch();
    prefix = checkpoints / "3.chk";
    fs::remove(resumed);
    feed_pipe(full, true);
    ok = ok && run(0, "3") && bytes(resumed) == bytes(path) && cache() == original;
    close_batch();
    const auto full_report = bytes(temp / "result");
    read_only = true;
    from_stdin = false;
    ok = ok && run(0, "3") && bytes(temp / "result") == full_report && cache() == original;
    from_stdin = true;
    std::ofstream(resumed) << "keep";
    for (const char* height : {"3", "auto"}) {
        prefix = std::string_view(height) == "auto" ? checkpoints : checkpoints / "3.chk";
        reject(full, false, height);
        reject(truncated, true, height);
        feed_pipe(full, true);
        ok = ok && run(0, height) && bytes(temp / "result") == full_report &&
             bytes(temp / "error").empty() && cache() == original && bytes(resumed) == "keep";
        close_batch();
    }
    head.back() = '7';
    ok = ok && run(1, "auto") && bytes(temp / "result").empty() && cache() == original;
    head = full_head;
    // Heights 4–6 are already damaged. Restore only height 3 for the retry.
    for (const char* name : {"1.chk", "2.chk", "3.chk"}) std::ofstream(checkpoints / name) << "bad";
    auto damaged_cache = cache();
    const auto third = checkpoints / "3.chk";
    auto check_read_only = [&](const char* height, const auto& expected_cache, std::string_view error) {
        prefix = std::string_view(height) == "auto" ? checkpoints : third;
        feed_pipe(full, true);
        ok = ok && run(error.empty() ? 0 : 1, height) &&
             bytes(temp / "result") == (error.empty() ? full_report : "") &&
             bytes(temp / "error") == error && cache() == expected_cache && bytes(resumed) == "keep";
        close_batch();
    };
    const auto no_checkpoint = "No valid confirmed execution checkpoint\n"
                               "Restore a verified checkpoint and retry the full recording from block 1\n";
    check_read_only("auto", damaged_cache, no_checkpoint);
    // A valid checkpoint at the same height can belong to another chain.
    genesis = dir / "contracts-genesis.json";
    recording = dir / "contracts.txt";
    head = contracts_head;
    checkpoints = temp / "contracts";
    fs::create_directory(checkpoints);
    ok = ok && run(0, nullptr, true);
    if (ok) fs::copy_file(checkpoints / "3.chk", third, fs::copy_options::overwrite_existing);
    checkpoints = temp / "checkpoints";
    genesis = dir / "requests-genesis.json";
    recording = dir / "requests.txt";
    head = full_head;
    const auto foreign = cache();
    check_read_only("auto", foreign, no_checkpoint);
    check_read_only("3", foreign, "Cannot verify execution checkpoint at height 3\n");
    if (ok) {
        damaged_cache.at(third) = original.at(third);
        std::ofstream(third) << original.at(third);
    }
    check_read_only("3", damaged_cache, "");
    check_read_only("auto", damaged_cache, "");
    // Skip a valid contracts snapshot above the last usable requests checkpoint.
    if (ok) fs::copy_file(temp / "contracts" / "6.chk", last, fs::copy_options::overwrite_existing);
    std::ofstream(history) << verified;
    for (bool missing : {false, true}) {
        if (missing) ok = ok && fs::remove(last);
        read_only = true;
        std::ofstream(resumed) << "keep";
        const auto mixed = cache();
        // Block 7 alone cannot bridge the gap back to the usable checkpoint at 3.
        suffix = true;
        for (bool extend : {false, true}) {
            for (const char* height : {"auto", "6"}) {
                feed_pipe(tail.substr(tail.find("block ", 1)), true);
                ok = ok && run(1, height, extend) && bytes(temp / "result").empty() &&
                     bytes(temp / "error") == "Cannot verify execution checkpoint at height 6\n" + (extend ? retry_repair : retry_full) &&
                     cache() == mixed && bytes(resumed) == "keep";
                close_batch();
            }
        }
        suffix = false;
        check_read_only("auto", mixed, "");
        read_only = false;
        feed_pipe(full, true);
        ok = ok && recover(3) && bytes(temp / "result") == full_report && cache() == mixed;
        close_batch();
    }
    ok = ok && recover(3, true) && bytes(history) == verified && bytes(fourth) == source &&
         bytes(fifth) == before && !fs::exists(checkpoints / "7.chk");
    fs::remove_all(checkpoints);
    fs::create_directory(checkpoints);
    ok = ok && run(0, nullptr, true) && bytes(history) == verified && bytes(last) == bytes(path);
    const auto clean = cache();
    for (const auto& entry : clean) std::ofstream(entry.first) << "bad";
    const auto unusable = cache();
    // The first rename is visible, but its directory sync fails.
    auto first_saved = unusable;
    first_saved.at(checkpoints / "1.chk") = clean.at(checkpoints / "1.chk");
    fail_sync = "1.chk";
    feed_pipe(full, true);
    ok = ok && run(1, nullptr, true) && bytes(temp / "result").empty() && cache() == first_saved &&
         bytes(temp / "error") == "Replaced execution checkpoint at height 1 but directory sync failed\n" + retry_repair;
    close_batch();
    fail_sync = nullptr;
    feed_pipe(full, true);
    ok = ok && recover(1, true) && cache() == clean;
    close_batch();
    // Model the same interruption with the old first checkpoint still present.
    for (const auto& entry : unusable) std::ofstream(entry.first) << entry.second;
    feed_pipe(full, true);
    ok = ok && run(1, "auto", true) && bytes(temp / "result").empty() && cache() == unusable &&
         bytes(temp / "error") == "No valid confirmed execution checkpoint\n"
                                  "Retry checkpoint-recording from block 1 without auto to rebuild from genesis\n";
    close_batch();
    feed_pipe(full, true);
    ok = ok && run(0, nullptr, true) && bytes(temp / "error").empty() && cache() == clean;
    close_batch();
    // Interrupt a fresh rebuild before replacing the damaged fourth checkpoint.
    for (const auto& entry : unusable) std::ofstream(entry.first) << entry.second;
    auto partial = unusable;
    for (int i = 1; i <= 3; ++i) {
        auto file = checkpoints / (std::to_string(i) + ".chk");
        partial.at(file) = clean.at(file);
    }
    feed_pipe(full, true);
    ok = ok && run(1, nullptr, true, clean.at(fourth).size() - 1) && bytes(temp / "result").empty() &&
         cache() == partial && bytes(temp / "error") == "Cannot save execution checkpoint at height 4\n" + retry_repair;
    close_batch();
    feed_pipe(full, true);
    ok = ok && recover(3, true) && bytes(temp / "result") == full_report && cache() == clean;
    close_batch();
    // Interrupt the auto retry after replacing 4.chk, then model either rename outcome.
    for (const auto& entry : partial) std::ofstream(entry.first) << entry.second;
    auto replaced = partial;
    replaced.at(fourth) = clean.at(fourth);
    fail_sync = "4.chk";
    feed_pipe(full, true);
    ok = ok && run(1, "auto", true) && bytes(temp / "result").empty() && cache() == replaced &&
         bytes(temp / "error") == "Replaced execution checkpoint at height 4 but directory sync failed\n" + retry_repair;
    close_batch();
    fail_sync = nullptr;
    for (int height : {4, 3}) {
        if (height == 3)
            for (const auto& entry : partial) std::ofstream(entry.first) << entry.second;
        feed_pipe(full, true);
        ok = ok && recover(height, true) && bytes(temp / "error").empty() && cache() == clean;
        close_batch();
    }
    for (bool fresh : {false, true}) {
        auto reset_cache = [&] {
            if (fresh) {
                fs::remove_all(checkpoints);
                fs::create_directory(checkpoints);
            } else {
                for (const auto& entry : original) std::ofstream(entry.first) << entry.second;
            }
        };
        auto retry_headers = [&](int height, const auto& report) {
            feed_pipe(suffix ? longer_tail : full, true);
            ok = ok && recover(height, true) && bytes(temp / "result") == report &&
                 bytes(temp / "error").empty() && cache() == clean;
            close_batch();
        };
        // A short header write preserves the previous history, including its absence.
        reset_cache();
        auto expected = clean;
        if (fresh) expected.erase(history);
        else expected.at(history) = four_headers;
        feed_pipe(full, true);
        ok = ok && run(1, fresh ? nullptr : "auto", true, verified.size() - 1) &&
             bytes(temp / "result").empty() && cache() == expected &&
             bytes(temp / "error") == "Cannot save checkpoint headers\n" + retry_repair;
        close_batch();
        retry_headers(6, height_six_report);

        // After rename, model both outcomes of a failed directory sync.
        reset_cache();
        fail_sync = "headers.txt";
        feed_pipe(full, true);
        ok = ok && run(1, fresh ? nullptr : "auto", true) && bytes(temp / "result").empty() && cache() == clean &&
             bytes(temp / "error") == "Replaced headers.txt but directory sync failed\n" + retry_repair;
        close_batch();
        fail_sync = nullptr;
        for (bool lost : {false, true}) {
            auto restore_history = [&] {
                if (!lost) return;
                if (fresh) ok = ok && fs::remove(history);
                else std::ofstream(history) << four_headers;
                ok = ok && cache() == expected;
            };
            auto check_fallback = [&](int height, const auto& report) {
                restore_history();
                if (height == 4) std::ofstream(fifth, std::ios::app) << "bad";
                if (ok) fs::resize_file(last, 1);
                const auto truncated = cache();
                read_only = true;
                auto check_read_only = [&](const auto& input) {
                    feed_pipe(input, true);
                    ok = ok && run(0, "auto") && bytes(temp / "result") == report &&
                         bytes(temp / "error").empty() && cache() == truncated && !fs::exists(resumed);
                    close_batch();
                };
                check_read_only(full);
                if (height == 4) {
                    suffix = true;
                    check_read_only(longer_tail);
                    suffix = false;
                }
                read_only = false;
                retry_headers(height, report);
                if (height == 4) {
                    for (const auto& entry : truncated) std::ofstream(entry.first) << entry.second;
                    ok = ok && cache() == truncated;
                    suffix = true;
                    feed_pipe(longer_tail.substr(0, longer_tail.rfind("reward ")), true);
                    ok = ok && run(1, "auto", true) && bytes(temp / "result").empty() &&
                         bytes(temp / "error") == invalid + "Suffix must start at block 5\n" &&
                         cache() == truncated;
                    close_batch();
                    retry_headers(height, report);
                    suffix = false;
                }
            };
            check_fallback(5, height_five_report);
            if (lost && !fresh) check_fallback(4, height_four_report);
            restore_history();
            retry_headers(6, height_six_report);
        }
    }
    from_stdin = false;
    fs::remove_all(checkpoints);
    fs::create_directory(checkpoints);
    fs::copy_file(path, checkpoints / "5.chk");
    std::ofstream(resumed) << "keep";
    ok = ok && run(1, "auto") && bytes(resumed) == "keep" &&
         run(1, "auto", true) && bytes(fifth) == bytes(path) && !fs::exists(last);
    fs::remove(path);
    fs::create_directory(path);
    ok = ok && run(1);
    fs::remove(path);
    fs::copy_file(recording, temp / "bad");
    std::ofstream(temp / "bad", std::ios::app) << "\nbad\n";
    recording = temp / "bad";
    ok = ok && run(1) && !fs::exists(path);
    recording = dir / "requests.txt";
    head.back() = '7';
    std::ofstream(path) << "keep";
    std::string content;
    ok = ok && run(1) && std::getline(std::ifstream(path), content) && content == "keep";
    fs::remove_all(temp);
    return ok;
}
#endif

static bool replay(const char* cli, const std::filesystem::path& dir, std::string name, unsigned count, unsigned txs,
                   std::string_view head) {
    std::ifstream file(dir / (name + "-genesis.json")), blocks(dir / (name + ".txt"));
    auto genesis = parse_genesis_json(std::string(std::istreambuf_iterator<char>(file), {}));
    if (!genesis) return false;
    if (name == "contracts") {
        // Mutations that previously decoded to the same signed bytes.
        std::string text(std::istreambuf_iterator<char>{blocks}, {});
        auto rejects = [&](size_t pos, size_t length, std::string_view replacement) {
            auto changed = text;
            changed.replace(pos, length, replacement);
            std::istringstream input(changed);
            return !verify_recording(*genesis, input, unhex(head));
        };
        auto plain = text.find(" - - - 1 ");
        auto nonce = text.find(":0:1:");
        auto end = text.find(' ', nonce);
        if (plain == text.npos || end == text.npos || !rejects(plain + 5, 1, "garbage") ||
            !rejects(nonce + 1, 1, "") || !rejects(end, 0, ",") || !rejects(end, 0, ":")) return false;
        blocks.clear();
        blocks.seekg(0);
    }
    BlockVisitor visit;
#ifdef N42_WITH_VM
    ReplayVM vm(*genesis);
    std::vector<Hash> roots;
    visit = [&](const Header& h, const Header* child, std::span<const Data> raw, std::span<const Reward> paid) {
        roots.push_back(h.state_root);
        if (h.number == 5 && child) {
            // A rejected deferred root must leave a valid retry possible.
            auto wrong = *child;
            wrong.state_root[0] ^= 1;
            auto original = vm.accounts;
            auto root = vm.state.root();
            if (vm.apply(h, &wrong, raw, paid) || vm.state.root() != root ||
                !changes(original, vm.accounts).empty()) return false;
        }
        return vm.apply(h, child, raw, paid);
    };
#endif
    auto stats = verify_recording(*genesis, blocks, unhex(head), visit);
    if (!stats || stats->blocks != count || stats->transactions != txs || stats->certificates != count - 1)
        return false;
#ifdef N42_WITH_VM
    if (name == "requests" && !export_requests(cli, dir, std::string(head), roots)) return false;
    if (vm.checked_blocks != count - 1 || vm.checked_txs + vm.tip_txs != txs) return false;
    std::cout << name << ": " << vm.checked_blocks << " parent blocks executed, " << vm.checked_txs
              << " transactions, " << vm.tip_txs << " tip transactions without child commitments\n";
#endif
    std::cout << name << ": " << stats->blocks << " headers, " << stats->certificates << " QCs, "
              << stats->transactions << " transaction hashes\n";
    return true;
}

int main(int argc, char** argv) {
    return argc != 3 ||
        !replay(argv[2], argv[1], "contracts", 40, 167, contracts_head) ||
        !replay(argv[2], argv[1], "requests", 7, 7, "0x83f0c9936a6ec2972ca431a34e843b215ccff7f22eb210d4b008e389c1739a96");
}
