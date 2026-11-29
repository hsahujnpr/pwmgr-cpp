#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/sha.h>

#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <climits>
#include <cctype>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <sys/select.h>
#include <termios.h>
#include <unistd.h>
#include <utility>
#include <vector>

namespace {

using Json = nlohmann::json;
using MasterKey = std::array<unsigned char, 32>;

struct Credential {
    std::string username;
    std::string password;
};

using SiteUsers = std::map<std::string, Credential>;
using CredentialStore = std::map<std::string, SiteUsers>;

struct Options {
    std::string database_path;
    std::string master_hash_path;
    std::string raw_credentials_path;
    std::string command;
    std::vector<std::string> arguments;
};

class TerminalMode {
public:
    explicit TerminalMode(bool raw) {
        if (!::isatty(STDIN_FILENO) || ::tcgetattr(STDIN_FILENO, &original_) != 0) {
            throw std::runtime_error("An interactive terminal is required");
        }

        termios changed = original_;
        if (raw) {
            changed.c_lflag &= static_cast<tcflag_t>(~(ICANON | ECHO));
            changed.c_cc[VMIN] = 1;
            changed.c_cc[VTIME] = 0;
        } else {
            changed.c_lflag &= static_cast<tcflag_t>(~ECHO);
        }
        if (::tcsetattr(STDIN_FILENO, TCSAFLUSH, &changed) != 0) {
            throw std::runtime_error("Could not configure terminal input");
        }
        active_ = true;
    }

    TerminalMode(const TerminalMode&) = delete;
    TerminalMode& operator=(const TerminalMode&) = delete;

    ~TerminalMode() {
        restore();
    }

    void restore() noexcept {
        if (active_) {
            ::tcsetattr(STDIN_FILENO, TCSAFLUSH, &original_);
            active_ = false;
        }
    }

private:
    termios original_{};
    bool active_ = false;
};

void wipe(std::string& value) {
    if (!value.empty()) {
        OPENSSL_cleanse(value.data(), value.size());
        value.clear();
    }
}

std::string prompt_password(const std::string& prompt) {
    std::cout << prompt << std::flush;
    TerminalMode mode(false);
    std::string result;
    if (!std::getline(std::cin, result)) {
        throw std::runtime_error("Could not read password");
    }
    mode.restore();
    std::cout << '\n';
    return result;
}

Options parse_options(int argc, char** argv) {
    Options result;
    std::vector<std::string> positional;
    for (int i = 1; i < argc; ++i) {
        const std::string arg(argv[i]);
        if (arg == "-h" || arg == "--help") {
            std::cout
                << "PWMGR password manager\n\n"
                << "Usage: pwmgr-cpp [-r RAW_FILE] -d DB_FILE -m MASTER_HASH_FILE "
                   "<command> [arguments]\n\n"
                << "Commands:\n"
                << "  set-master-password\n"
                << "  add <site> <user> <username>\n"
                << "  retrieve <site> <user>\n"
                << "  update <site> <user> <username>\n"
                << "  delete <site> <user>\n"
                << "  list\n"
                << "  show <site>\n";
            std::exit(0);
        }
        if (arg == "--version") {
            std::cout << "pwmgr-cpp 0.1.0\n";
            std::exit(0);
        }

        std::string* destination = nullptr;
        if (arg == "-r" || arg == "--raw-cred-file-name") {
            destination = &result.raw_credentials_path;
        } else if (arg == "-d" || arg == "--db-file-name") {
            destination = &result.database_path;
        } else if (arg == "-m" || arg == "--master-key-hash-file-name") {
            destination = &result.master_hash_path;
        } else if (!arg.empty() && arg.front() == '-') {
            throw std::runtime_error("Unknown option: " + arg);
        }

        if (destination != nullptr) {
            if (++i >= argc) {
                throw std::runtime_error("Missing value for option: " + arg);
            }
            *destination = argv[i];
        } else {
            positional.push_back(arg);
        }
    }

    if (result.database_path.empty() || result.master_hash_path.empty()) {
        throw std::runtime_error("Both -d DB_FILE and -m MASTER_HASH_FILE are required");
    }
    if (positional.empty()) {
        throw std::runtime_error("A command is required; use --help for usage");
    }
    result.command = positional.front();
    result.arguments.assign(positional.begin() + 1, positional.end());

    const std::map<std::string, std::size_t> command_arity = {
        {"set-master-password", 0}, {"add", 3}, {"retrieve", 2},
        {"update", 3}, {"delete", 2}, {"list", 0}, {"show", 1},
    };
    const auto command = command_arity.find(result.command);
    if (command == command_arity.end()) {
        throw std::runtime_error("Unknown command: " + result.command);
    }
    if (result.arguments.size() != command->second) {
        throw std::runtime_error("Wrong number of arguments for command: " + result.command);
    }
    return result;
}

std::string base64_encode(const unsigned char* data, std::size_t size) {
    if (size > static_cast<std::size_t>(INT_MAX)) {
        throw std::runtime_error("Data is too large to encode");
    }
    std::string encoded(4 * ((size + 2) / 3), '\0');
    const int written = EVP_EncodeBlock(
        reinterpret_cast<unsigned char*>(encoded.data()), data, static_cast<int>(size));
    if (written < 0) {
        throw std::runtime_error("Base64 encoding failed");
    }
    encoded.resize(static_cast<std::size_t>(written));
    return encoded;
}

std::vector<unsigned char> base64_decode(const std::string& encoded) {
    if (encoded.size() % 4 != 0 ||
        encoded.size() > static_cast<std::size_t>(INT_MAX)) {
        throw std::runtime_error("Invalid Base64 data");
    }
    for (std::size_t i = 0; i < encoded.size(); ++i) {
        const unsigned char ch = static_cast<unsigned char>(encoded[i]);
        const bool alphabet = (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') ||
                              (ch >= '0' && ch <= '9') || ch == '+' || ch == '/';
        const bool padding = ch == '=' && i >= encoded.size() - 2;
        if (!alphabet && !padding) {
            throw std::runtime_error("Invalid Base64 data");
        }
    }
    if (encoded.empty()) {
        return {};
    }

    std::vector<unsigned char> decoded(3 * (encoded.size() / 4));
    const int written = EVP_DecodeBlock(
        decoded.data(),
        reinterpret_cast<const unsigned char*>(encoded.data()),
        static_cast<int>(encoded.size()));
    if (written < 0) {
        throw std::runtime_error("Invalid Base64 data");
    }
    std::size_t size = static_cast<std::size_t>(written);
    if (encoded.back() == '=') {
        --size;
    }
    if (encoded.size() >= 2 && encoded[encoded.size() - 2] == '=') {
        --size;
    }
    decoded.resize(size);
    return decoded;
}

MasterKey derive_master_key(const std::string& password) {
    MasterKey key{};
    SHA256(reinterpret_cast<const unsigned char*>(password.data()), password.size(), key.data());
    return key;
}

MasterKey verify_master_password(const std::string& password,
                                const std::string& encoded_hash) {
    const auto stored = base64_decode(encoded_hash);
    const MasterKey key = derive_master_key(password);
    if (stored.size() != key.size() ||
        CRYPTO_memcmp(stored.data(), key.data(), key.size()) != 0) {
        throw std::runtime_error("Master password verification failed");
    }
    return key;
}

std::string encrypt_password(const std::string& plaintext, const MasterKey& key) {
    if (plaintext.size() > static_cast<std::size_t>(INT_MAX)) {
        throw std::runtime_error("Password is too long to encrypt");
    }
    std::array<unsigned char, 12> nonce{};
    if (RAND_bytes(nonce.data(), static_cast<int>(nonce.size())) != 1) {
        throw std::runtime_error("Could not generate encryption nonce");
    }

    EVP_CIPHER_CTX* raw_context = EVP_CIPHER_CTX_new();
    if (raw_context == nullptr) {
        throw std::runtime_error("Could not initialize encryption");
    }
    const auto cleanup = [](EVP_CIPHER_CTX* context) { EVP_CIPHER_CTX_free(context); };
    std::unique_ptr<EVP_CIPHER_CTX, decltype(cleanup)> context(raw_context, cleanup);

    std::vector<unsigned char> ciphertext(plaintext.size() + 16);
    int written = 0;
    int final_written = 0;
    if (EVP_EncryptInit_ex(context.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(context.get(), EVP_CTRL_GCM_SET_IVLEN,
                            static_cast<int>(nonce.size()), nullptr) != 1 ||
        EVP_EncryptInit_ex(context.get(), nullptr, nullptr, key.data(), nonce.data()) != 1 ||
        EVP_EncryptUpdate(context.get(), ciphertext.data(), &written,
                          reinterpret_cast<const unsigned char*>(plaintext.data()),
                          static_cast<int>(plaintext.size())) != 1 ||
        EVP_EncryptFinal_ex(context.get(), ciphertext.data() + written, &final_written) != 1) {
        throw std::runtime_error("AES-GCM encryption failed");
    }
    ciphertext.resize(static_cast<std::size_t>(written + final_written) + 16);
    if (EVP_CIPHER_CTX_ctrl(context.get(), EVP_CTRL_GCM_GET_TAG, 16,
                            ciphertext.data() + written + final_written) != 1) {
        throw std::runtime_error("Could not finalize AES-GCM encryption");
    }

    std::vector<unsigned char> combined;
    combined.reserve(nonce.size() + ciphertext.size());
    combined.insert(combined.end(), nonce.begin(), nonce.end());
    combined.insert(combined.end(), ciphertext.begin(), ciphertext.end());
    return base64_encode(combined.data(), combined.size());
}

std::string decrypt_password(const std::string& encoded, const MasterKey& key) {
    const auto combined = base64_decode(encoded);
    constexpr std::size_t nonce_size = 12;
    constexpr std::size_t tag_size = 16;
    if (combined.size() < nonce_size + tag_size) {
        throw std::runtime_error("Encrypted data is too short");
    }
    const std::size_t ciphertext_size = combined.size() - nonce_size - tag_size;
    if (ciphertext_size > static_cast<std::size_t>(INT_MAX)) {
        throw std::runtime_error("Encrypted data is too large");
    }

    EVP_CIPHER_CTX* raw_context = EVP_CIPHER_CTX_new();
    if (raw_context == nullptr) {
        throw std::runtime_error("Could not initialize decryption");
    }
    const auto cleanup = [](EVP_CIPHER_CTX* context) { EVP_CIPHER_CTX_free(context); };
    std::unique_ptr<EVP_CIPHER_CTX, decltype(cleanup)> context(raw_context, cleanup);

    std::string plaintext(ciphertext_size, '\0');
    int written = 0;
    int final_written = 0;
    if (EVP_DecryptInit_ex(context.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(context.get(), EVP_CTRL_GCM_SET_IVLEN,
                            static_cast<int>(nonce_size), nullptr) != 1 ||
        EVP_DecryptInit_ex(context.get(), nullptr, nullptr, key.data(), combined.data()) != 1 ||
        EVP_DecryptUpdate(context.get(), reinterpret_cast<unsigned char*>(plaintext.data()),
                          &written, combined.data() + nonce_size,
                          static_cast<int>(ciphertext_size)) != 1 ||
        EVP_CIPHER_CTX_ctrl(context.get(), EVP_CTRL_GCM_SET_TAG, static_cast<int>(tag_size),
                            const_cast<unsigned char*>(combined.data() + nonce_size + ciphertext_size)) != 1 ||
        EVP_DecryptFinal_ex(context.get(),
                            reinterpret_cast<unsigned char*>(plaintext.data()) + written,
                            &final_written) != 1) {
        wipe(plaintext);
        throw std::runtime_error("AES-GCM decryption failed (wrong key or corrupt data)");
    }
    plaintext.resize(static_cast<std::size_t>(written + final_written));
    return plaintext;
}

CredentialStore load_database(const std::string& path) {
    if (!std::filesystem::exists(path)) {
        return {};
    }
    std::ifstream input(path);
    if (!input) {
        throw std::runtime_error("Could not open credential database: " + path);
    }
    Json document;
    try {
        input >> document;
    } catch (const Json::exception& error) {
        throw std::runtime_error("Could not parse credential database: " +
                                 std::string(error.what()));
    }
    if (!document.is_object()) {
        throw std::runtime_error("Credential database must be a JSON object");
    }

    CredentialStore store;
    for (auto site = document.begin(); site != document.end(); ++site) {
        if (!site.value().is_object()) {
            throw std::runtime_error("Invalid site entry in credential database");
        }
        auto& users = store[site.key()];
        for (auto user = site.value().begin(); user != site.value().end(); ++user) {
            if (!user.value().is_object() ||
                !user.value().contains("username") ||
                !user.value().contains("password") ||
                !user.value()["username"].is_string() ||
                !user.value()["password"].is_string()) {
                throw std::runtime_error("Invalid credential entry in database");
            }
            users.emplace(user.key(), Credential{
                user.value()["username"].get<std::string>(),
                user.value()["password"].get<std::string>(),
            });
        }
    }
    return store;
}

void save_database(const std::string& path, const CredentialStore& store) {
    Json document = Json::object();
    for (const auto& [site, users] : store) {
        document[site] = Json::object();
        for (const auto& [user, credential] : users) {
            document[site][user] = {
                {"username", credential.username},
                {"password", credential.password},
            };
        }
    }

    std::ofstream output(path, std::ios::trunc);
    if (!output) {
        throw std::runtime_error("Could not open credential database for writing: " + path);
    }
    output << document.dump(2) << '\n';
    if (!output) {
        throw std::runtime_error("Could not write credential database: " + path);
    }
}

std::string read_master_hash(const std::string& path) {
    std::ifstream input(path);
    if (!input) {
        throw std::runtime_error("Master key hash file not found: " + path);
    }
    std::string encoded;
    std::getline(input, encoded);
    return encoded;
}

void write_master_hash(const std::string& path, const MasterKey& key) {
    const std::string encoded = base64_encode(key.data(), key.size());
    std::ofstream output(path, std::ios::trunc);
    if (!output) {
        throw std::runtime_error("Could not open master key hash file for writing: " + path);
    }
    output << encoded;
    if (!output) {
        throw std::runtime_error("Could not write master key hash file: " + path);
    }
}

CredentialStore import_raw_credentials(const std::string& path, const MasterKey& key) {
    std::ifstream input(path);
    if (!input) {
        throw std::runtime_error("Could not open raw credentials file: " + path);
    }
    CredentialStore store;
    std::string line;
    std::size_t line_number = 0;
    while (std::getline(input, line)) {
        ++line_number;
        std::vector<std::string> fields;
        std::string field;
        for (char ch : line) {
            if (std::isspace(static_cast<unsigned char>(ch))) {
                if (!field.empty()) {
                    fields.push_back(std::move(field));
                    field.clear();
                }
            } else {
                field.push_back(ch);
            }
        }
        if (!field.empty()) {
            fields.push_back(std::move(field));
        }
        if (fields.empty()) {
            continue;
        }
        if (fields.size() < 4) {
            throw std::runtime_error("Unable to parse raw credentials at line " +
                                     std::to_string(line_number));
        }
        auto& users = store[fields[0]];
        users[fields[1]] = Credential{fields[2], encrypt_password(fields[3], key)};
        wipe(fields[3]);
    }
    if (input.bad()) {
        throw std::runtime_error("Error reading raw credentials file: " + path);
    }
    return store;
}

void display_credential(const std::string& user, const Credential& credential) {
    std::cout << "\tUser: " << user << "\n\tCredentials: Username: "
              << credential.username << ", \n\t\t     Password: <<<***ENCRYPTED***>>>\n\n";
}

void display_password_and_clear(const std::string& password) {
    TerminalMode mode(true);
    std::cout << password << std::flush;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(15);
    while (std::chrono::steady_clock::now() < deadline) {
        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
            deadline - std::chrono::steady_clock::now());
        timeval timeout{};
        timeout.tv_sec = static_cast<time_t>(remaining.count() / 1000);
        timeout.tv_usec = static_cast<suseconds_t>((remaining.count() % 1000) * 1000);
        fd_set input;
        FD_ZERO(&input);
        FD_SET(STDIN_FILENO, &input);
        const int ready = ::select(STDIN_FILENO + 1, &input, nullptr, nullptr, &timeout);
        if (ready > 0) {
            char key = 0;
            (void)::read(STDIN_FILENO, &key, 1);
            break;
        }
        if (ready < 0 && errno != EINTR) {
            throw std::runtime_error("Could not wait for key input");
        }
    }
    mode.restore();
    std::cout << "\r\033[K" << std::flush;
}

void require_password_match(std::string& first, std::string& second) {
    if (first != second) {
        wipe(first);
        wipe(second);
        throw std::runtime_error("Passwords do not match, exiting");
    }
    wipe(second);
}

void run(const Options& options) {
    std::cout << "Welcome to Credential manager!\n==============================\n";
    std::string input_master_password = prompt_password("Enter Master Password: ");
    const MasterKey master_key = verify_master_password(
        input_master_password, read_master_hash(options.master_hash_path));
    wipe(input_master_password);

    CredentialStore store = options.raw_credentials_path.empty()
        ? load_database(options.database_path)
        : import_raw_credentials(options.raw_credentials_path, master_key);

    const auto& args = options.arguments;
    if (options.command == "set-master-password") {
        std::string new_password = prompt_password("Enter new Master Password: ");
        std::string confirmation = prompt_password("Re-enter new Master Password: ");
        require_password_match(new_password, confirmation);
        const MasterKey new_key = derive_master_key(new_password);

        for (auto& [site, users] : store) {
            for (auto& [user, credential] : users) {
                try {
                    std::string cleartext = decrypt_password(credential.password, master_key);
                    credential.password = encrypt_password(cleartext, new_key);
                    wipe(cleartext);
                } catch (const std::exception& error) {
                    wipe(new_password);
                    throw std::runtime_error("Could not re-encrypt credential for user " +
                                             user + " at site " + site + ": " + error.what());
                }
            }
        }
        write_master_hash(options.master_hash_path, new_key);
        save_database(options.database_path, store);
        wipe(new_password);
    } else if (options.command == "list") {
        for (const auto& [site, users] : store) {
            std::cout << "Site: " << site << '\n';
            for (const auto& [user, credential] : users) {
                display_credential(user, credential);
            }
        }
    } else if (options.command == "show") {
        const auto site = store.find(args[0]);
        if (site != store.end()) {
            std::cout << "Site: " << site->first << '\n';
            for (const auto& [user, credential] : site->second) {
                display_credential(user, credential);
            }
        }
    } else if (options.command == "add") {
        std::string password = prompt_password("Enter Password: ");
        std::string confirmation = prompt_password("Re-enter Password: ");
        require_password_match(password, confirmation);
        const std::string encrypted = encrypt_password(password, master_key);
        wipe(password);

        auto& users = store[args[0]];
        if (users.find(args[1]) != users.end()) {
            std::cout << "Credentials exist for Site: " << args[0] << " User: "
                      << args[1] << " - Use 'Update' instead\n";
        } else {
            std::cout << "Adding new user for Site: " << args[0] << " User: "
                      << args[1] << '\n';
            users.emplace(args[1], Credential{args[2], encrypted});
        }
    } else if (options.command == "delete") {
        const auto site = store.find(args[0]);
        if (site == store.end()) {
            std::cout << "No Credentials exist for this Site - Nothing to delete!\n";
        } else {
            const auto user = site->second.find(args[1]);
            if (user == site->second.end()) {
                std::cout << "No Credentials exist for Site: " << args[0] << " User: "
                          << args[1] << " - Nothing to delete!\n";
            } else {
                std::cout << "Removing Credentials for Site: " << args[0] << " User: "
                          << args[1] << '\n';
                site->second.erase(user);
            }
            if (site->second.empty()) {
                std::cout << "No more Credentials exist for this Site - Removing site!\n";
                store.erase(site);
            }
        }
    } else if (options.command == "retrieve") {
        const auto site = store.find(args[0]);
        if (site == store.end()) {
            std::cout << "No Credentials exist for this Site!\n";
        } else {
            const auto user = site->second.find(args[1]);
            if (user == site->second.end()) {
                std::cout << "No Credentials exist for Site: " << args[0] << " User: "
                          << args[1] << "!\n";
            } else {
                std::string cleartext = decrypt_password(user->second.password, master_key);
                std::cout << "Credentials for Site: " << args[0] << " User: " << args[1]
                          << "\n                username: " << user->second.username
                          << " password: ";
                display_password_and_clear(cleartext);
                wipe(cleartext);
                std::cout << '\n';
            }
        }
    } else if (options.command == "update") {
        const auto site = store.find(args[0]);
        if (site == store.end() || site->second.find(args[1]) == site->second.end()) {
            std::cout << "No Credentials exist for this Site/User - Nothing to update!\n";
        } else {
            std::cout << "Updating Credentials for Site: " << args[0] << " User: "
                      << args[1] << '\n';
            std::string password = prompt_password("Enter Password: ");
            std::string confirmation = prompt_password("Re-enter Password: ");
            require_password_match(password, confirmation);
            const std::string encrypted = encrypt_password(password, master_key);
            wipe(password);
            site->second[args[1]] = Credential{args[2], encrypted};
            std::cout << "Updating credential username for " << args[1] << '\n';
        }
    }

    save_database(options.database_path, store);
}

}  // namespace

int main(int argc, char** argv) {
    try {
        run(parse_options(argc, argv));
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Error: " << error.what() << '\n';
        return 1;
    }
}
