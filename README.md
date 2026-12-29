# TxtEncoder

### *Window version in the works*

A lightweight, zero-dependency C++23 command-line tool for encrypting sensitive text files (`unsafe.txt`) into Base64-encoded ciphertext (`safe.txt`) on Linux.

Built from scratch using standard C++ and direct Linux kernel syscalls.

## Features

- **From-Scratch Cryptography:** Implements ChaCha20 stream encryption and SHA-256 hashing/key stretching with zero third-party libraries.
- **Authenticated Integrity:** Embeds a SHA-256 checksum inside the encrypted payload and verifies it in constant time before writing decrypted files to disk.
- **Memory & Process Hardening:**
  - Locks process memory (`mlockall`) to prevent sensitive keys or plaintext from paging to swap.
  - Disables core dumps (`prctl(PR_SET_DUMPABLE, 0)`).
  - Scrubs passphrases, keys, and plaintext buffers from RAM (`explicit_bzero`) immediately after use.
- **Safe File Handling:** Reads passphrases directly from `/dev/tty` with terminal echo disabled, creates output files with `0600` permissions, and refuses to overwrite existing files or follow symlinks (`O_CREAT | O_EXCL | O_NOFOLLOW`).

## Project Structure

- `Makefile` – Build configuration with PIE/ASLR and symbol stripping.
- `main.cpp` – Process hardening, TTY passphrase input, file packing/unpacking, and memory cleanup.
- `crypto.hpp` / `crypto.cpp` – SHA-256 implementation, 100,000-round key derivation, and ChaCha20 cipher.
- `base64.hpp` / `base64.cpp` – Compile-time lookup Base64 encoder and decoder.

## Build

Requires a C++23-capable compiler (`g++`) and `make` on Linux:

```bash
make
```

This produces a single standalone binary named `txt_enc`.

## Usage

Copy `txt_enc` into the directory containing your file.

### Encrypt (`unsafe.txt` → `safe.txt`)
```bash
./txt_enc
```
You will be prompted to enter and confirm a passphrase. Once encrypted, `safe.txt` is created with `0600` permissions. Remember to securely delete `unsafe.txt` afterward.

### Decrypt (`safe.txt` → `unsafe.txt`)
```bash
./txt_enc -d
```
Enter your passphrase to verify integrity and restore `unsafe.txt`.

## File Format (`safe.txt`)

`safe.txt` contains a Base64-encoded binary payload structured as:

```text
[ 16-byte Salt ] + [ 12-byte Nonce ] + [ ChaCha20( 32-byte SHA-256 Checksum + Plaintext ) ]
```

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

