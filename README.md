# PWMGR in C++

This is a C++17 implementation of the PWMGR CLI. It reads and writes the same
JSON credential database and master-key file as the Rust implementation, so the
two programs can use the same files.

## Requirements and build

- CMake 3.16 or newer
- A C++17 compiler
- OpenSSL
- nlohmann/json 3.2 or newer

On macOS with Homebrew:

```sh
brew install cmake openssl nlohmann-json
cmake -S . -B build \
  -DOPENSSL_ROOT_DIR="$(brew --prefix openssl@3)"
cmake --build build
```

On systems where OpenSSL and nlohmann/json are installed in standard locations:

```sh
cmake -S . -B build
cmake --build build
```

The executable is `build/pwmgr-cpp`.

## Usage

Pass the same database and master-hash paths used by the Rust program:

```sh
build/pwmgr-cpp -d data/cred_db.json -m data/pwmgr_master_hash list
build/pwmgr-cpp -d data/cred_db.json -m data/pwmgr_master_hash show gmail
build/pwmgr-cpp -d data/cred_db.json -m data/pwmgr_master_hash add gmail self me@gmail
build/pwmgr-cpp -d data/cred_db.json -m data/pwmgr_master_hash retrieve gmail self
build/pwmgr-cpp -d data/cred_db.json -m data/pwmgr_master_hash update gmail self me@gmail
build/pwmgr-cpp -d data/cred_db.json -m data/pwmgr_master_hash delete gmail self
build/pwmgr-cpp -d data/cred_db.json -m data/pwmgr_master_hash set-master-password
```

The optional `-r` / `--raw-cred-file-name` option imports credentials from
whitespace-separated `<site> <user> <username> <password>` lines and replaces
the database, matching the Rust CLI:

```sh
build/pwmgr-cpp -r data/raw_credentials.dat \
  -d data/cred_db.json -m data/pwmgr_master_hash list
```

Master passwords and credential passwords are prompted without terminal echo.
Retrieved passwords are erased from the terminal when a key is pressed or after
15 seconds. Retrieval requires an interactive terminal.

## Compatibility and security

The implementation preserves the Rust program's existing format: SHA-256 of
the master password is stored as standard Base64, and credential passwords use
AES-256-GCM with a random 12-byte nonce, followed by ciphertext and the
authentication tag, all encoded as standard Base64. This is for interoperability;
the inherited unsalted, single-round SHA-256 master-password derivation is not
recommended for a new password manager.
