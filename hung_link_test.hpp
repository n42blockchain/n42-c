{
    // A peer dials again while this node still holds its old link, on which nothing is read any more. The node has data for
    // it that can't go out, and then no keepalive probe ends the link. The new one has to work soon.
    using namespace std::chrono;
    const auto hung = dir / "hung-link", pem = dir / "hung-link.pem";
    CHECK(fs::create_directory(hung));
    {
        std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> made(EVP_PKEY_Q_keygen(nullptr, nullptr, "ED25519"), EVP_PKEY_free);
        std::unique_ptr<BIO, decltype(&BIO_free)> out(BIO_new_file(pem.c_str(), "w"), BIO_free);
        CHECK(made && out && PEM_write_bio_PrivateKey(out.get(), made.get(), nullptr, nullptr, 0, nullptr, nullptr));
    }
    const NoiseIdentity caller, receiver(pem.c_str());
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t size = sizeof addr;
    const int probe = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(!bind(probe, reinterpret_cast<sockaddr*>(&addr), size) && !getsockname(probe, reinterpret_cast<sockaddr*>(&addr), &size));
    close(probe);
    const auto child = fork();
    CHECK(child >= 0);
    if (!child) {
        dup2(open((dir / "hung-link.log").c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600), 2);
        const auto route = "listen:" + std::to_string(ntohs(addr.sin_port)), pin = "noise:" + hex(caller.public_key());
        execl(argv[2], argv[2], "run", config_path.c_str(), hung.c_str(), key_path.c_str(), "forever",
              "--noise-key", pem.c_str(), route.c_str(), pin.c_str(), "--new", nullptr);
        _exit(127);
    }
    struct Dialled {
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        PeerSocket peer;
        explicit Dialled(const Hash& genesis) : peer(fd, genesis) {}
        ~Dialled() { close(fd); }
    };
    auto dial = [&] {
        auto link = std::make_unique<Dialled>(genesis);
        const timeval limit{2, 0};
        const int little = 1; // The system takes its least.
        setsockopt(link->fd, SOL_SOCKET, SO_RCVBUF, &little, sizeof little);
        const auto key = receiver.public_key();
        for (int option : {SO_RCVTIMEO, SO_SNDTIMEO}) setsockopt(link->fd, SOL_SOCKET, option, &limit, sizeof limit);
        if (connect(link->fd, reinterpret_cast<sockaddr*>(&addr), sizeof addr) || !link->peer.noise(key, caller) ||
            !peer_status(link->peer, genesis, 0, true) || !PeerStream(link->peer, 3).identify() || !link->peer.subscribe(5)) link.reset();
        return link;
    };
    auto hears = [&](Dialled& link) { // A message of the node's vote.
        link.peer.deadline = steady_clock::now() + seconds(30);
        return bool(link.peer.next_publication(genesis));
    };
    // Dials until a link stays and brings something.
    auto reached = [&](seconds limit) {
        const auto until = steady_clock::now() + limit;
        while (steady_clock::now() < until) {
            if (auto link = dial(); link && hears(*link)) return link;
            std::this_thread::sleep_for(milliseconds(200));
        }
        return std::unique_ptr<Dialled>{};
    };
    auto old = reached(seconds(10));
    bool ok = bool(old);
    if (ok) {
        // The answers fill the window. Nobody reads them.
        for (uint32_t id = 7; ok && id < 87; id += 2) {
            ok = PeerStream(old->peer, id).ask_status();
            std::this_thread::sleep_for(milliseconds(50)); // The node bounds the frames of one second.
        }
        const auto start = steady_clock::now();
        ok = ok && reached(seconds(45));
        std::cerr << "a new link beside a hung one after " << duration_cast<seconds>(steady_clock::now() - start).count() << " s\n";
    }
    kill(child, SIGKILL);
    CHECK(waitpid(child, nullptr, 0) == child);
    std::cerr << std::ifstream(dir / "hung-link.log").rdbuf();
    CHECK(ok);
}
