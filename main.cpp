#include "base64.hpp"
#include "crypto.hpp"

#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/random.h>
#include <termios.h>
#include <unistd.h>
#include <vector>

namespace {

constexpr size_t kSaltSize = 16;
constexpr size_t kNonceSize = 12;
constexpr size_t kHashSize = 32;

void lock_process_memory() {
    prctl(PR_SET_DUMPABLE, 0);
    mlockall(MCL_CURRENT | MCL_FUTURE);
}

void wipe_bytes(std::vector<uint8_t>& buf) {
    if (!buf.empty()) {
        explicit_bzero(buf.data(), buf.size());
        buf.clear();
    }
}

void wipe_string(std::string& str) {
    if (!str.empty()) {
        explicit_bzero(str.data(), str.size());
        str.clear();
    }
}

// Reads password directly from /dev/tty with terminal echo disabled
std::string read_passphrase(std::string_view prompt) {
    int tty_fd = open("/dev/tty", O_RDWR);
    if (tty_fd < 0) {
        throw std::runtime_error("Failed to open /dev/tty for password prompt");
    }

    termios old_term{};
    tcgetattr(tty_fd, &old_term);
    termios new_term = old_term;
    new_term.c_lflag &= ~static_cast<tcflag_t>(ECHO);
    tcsetattr(tty_fd, TCSANOW, &new_term);

    write(tty_fd, prompt.data(), prompt.size());

    std::string pass;
    char ch = 0;
    while (read(tty_fd, &ch, 1) == 1 && ch != '\n' && ch != '\r') {
        pass.push_back(ch);
    }

    write(tty_fd, "\n", 1);
    tcsetattr(tty_fd, TCSANOW, &old_term);
    close(tty_fd);

    if (pass.empty()) {
        throw std::runtime_error("Passphrase cannot be empty");
    }
    return pass;
}

std::vector<uint8_t> random_bytes(size_t count) {
    std::vector<uint8_t> out(count);
    size_t total = 0;
    while (total < count) {
        ssize_t n = getrandom(out.data() + total, count - total, 0);
        if (n < 0) {
            throw std::runtime_error("getrandom() failed");
        }
        total += static_cast<size_t>(n);
    }
    return out;
}

std::vector<uint8_t> read_file_bytes(const char* path) {
    std::ifstream file(path, std::ios::binary);
    if (!file) {
        throw std::runtime_error(std::string("Cannot open file: ") + path);
    }
    return std::vector<uint8_t>(
        std::istreambuf_iterator<char>(file),
        std::istreambuf_iterator<char>()
    );
}

void write_file_bytes(const char* path, std::span<const uint8_t> data) {
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    if (fd < 0) {
        throw std::runtime_error(
            std::string("Refusing to write (file already exists or cannot be created): ") + path
        );
    }
    size_t total = 0;
    while (total < data.size()) {
        ssize_t n = write(fd, data.data() + total, data.size() - total);
        if (n <= 0) {
            close(fd);
            throw std::runtime_error(std::string("Write error on: ") + path);
        }
        total += static_cast<size_t>(n);
    }
    close(fd);
}

void encrypt_file() {
    auto plaintext = read_file_bytes("unsafe.txt");
    auto pass = read_passphrase("Enter encryption passphrase: ");
    auto confirm = read_passphrase("Confirm passphrase: ");

    if (pass != confirm) {
        wipe_string(pass);
        wipe_string(confirm);
        wipe_bytes(plaintext);
        throw std::runtime_error("Passphrases do not match");
    }
    wipe_string(confirm);

    auto salt = random_bytes(kSaltSize);
    auto nonce = random_bytes(kNonceSize);
    auto key = crypto::derive_key(pass, salt);
    wipe_string(pass);

    // Prepend SHA-256 hash of plaintext so decryption can verify integrity
    auto digest = crypto::sha256(plaintext);
    std::vector<uint8_t> payload;
    payload.reserve(digest.size() + plaintext.size());
    payload.insert(payload.end(), digest.begin(), digest.end());
    payload.insert(payload.end(), plaintext.begin(), plaintext.end());
    wipe_bytes(plaintext);

    auto ciphertext = crypto::encrypt(payload, key, nonce);
    wipe_bytes(payload);
    wipe_bytes(key);

    // Pack [Salt (16B)] + [Nonce (12B)] + [Ciphertext]
    std::vector<uint8_t> packed;
    packed.reserve(kSaltSize + kNonceSize + ciphertext.size());
    packed.insert(packed.end(), salt.begin(), salt.end());
    packed.insert(packed.end(), nonce.begin(), nonce.end());
    packed.insert(packed.end(), ciphertext.begin(), ciphertext.end());

    std::string b64 = base64::encode(packed) + "\n";
    write_file_bytes("safe.txt", std::span<const uint8_t>(
        reinterpret_cast<const uint8_t*>(b64.data()), b64.size()
    ));
    wipe_string(b64);
}

void decrypt_file() {
    auto raw_b64 = read_file_bytes("safe.txt");
    std::string_view b64_view(reinterpret_cast<const char*>(raw_b64.data()), raw_b64.size());
    auto packed = base64::decode(b64_view);

    if (packed.size() < kSaltSize + kNonceSize + kHashSize) {
        throw std::runtime_error("safe.txt is corrupted or too short");
    }

    std::span<const uint8_t> salt(packed.data(), kSaltSize);
    std::span<const uint8_t> nonce(packed.data() + kSaltSize, kNonceSize);
    std::span<const uint8_t> ciphertext(
        packed.data() + kSaltSize + kNonceSize,
        packed.size() - kSaltSize - kNonceSize
    );

    auto pass = read_passphrase("Enter decryption passphrase: ");
    auto key = crypto::derive_key(pass, salt);
    wipe_string(pass);

    auto payload = crypto::decrypt(ciphertext, key, nonce);
    wipe_bytes(key);

    std::span<const uint8_t> expected_hash(payload.data(), kHashSize);
    std::span<const uint8_t> plaintext(payload.data() + kHashSize, payload.size() - kHashSize);
    auto actual_hash = crypto::sha256(plaintext);

    // Constant-time hash comparison to verify password & integrity
    uint8_t diff = 0;
    for (size_t i = 0; i < kHashSize; ++i) {
        diff |= expected_hash[i] ^ actual_hash[i];
    }
    if (diff != 0) {
        wipe_bytes(payload);
        throw std::runtime_error("Wrong passphrase or tampered safe.txt");
    }

    write_file_bytes("unsafe.txt", plaintext);
    wipe_bytes(payload);
}

} // namespace

int main(int argc, char* argv[]) {
    lock_process_memory();

    try {
        if (argc == 1) {
            encrypt_file();
            std::cout << "Encrypted unsafe.txt -> safe.txt\n";
        } else if (argc == 2 && std::string_view(argv[1]) == "-d") {
            decrypt_file();
            std::cout << "Decrypted safe.txt -> unsafe.txt\n";
        } else {
            std::cerr << "Usage: " << argv[0] << " [-d]\n";
            return 1;
        }
    } catch (const std::exception& ex) {
        std::cerr << "Error: " << ex.what() << "\n";
        return 1;
    }

    return 0;
}

