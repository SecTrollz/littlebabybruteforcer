# littlebabybruteforcer

`littlebabybruteforcer` is a Linux password-recovery utility for OpenSSL
`openssl enc -salt` backup files that have a `Salted__` header. It is intended
for recovering passwords on files you own or are explicitly authorized to test,
including authorized router or firmware backups.

The tool first tries a small set of common vendor/default passwords, then can
test one or more wordlists over the CPU. It recognizes the container format,
detects candidate encryption plans, supports pinned plan selection, and writes
the recovered password and decrypted plaintext to the working directory.

## Supported encryption plans

The `--list-plans` command prints the full registry for the build. Built-in
plans include:

| Plan ID | Format |
| --- | --- |
| `openssl-aes256cbc-md5` | AES-256-CBC, EVP_BytesToKey, MD5 |
| `openssl-aes256cbc-sha1` | AES-256-CBC, EVP_BytesToKey, SHA-1 |
| `openssl-aes256cbc-sha256` | AES-256-CBC, EVP_BytesToKey, SHA-256 |
| `openssl-aes128cbc-md5` | AES-128-CBC, EVP_BytesToKey, MD5 |
| `openssl-aes128cbc-sha256` | AES-128-CBC, EVP_BytesToKey, SHA-256 |
| `openssl-aes192cbc-md5` | AES-192-CBC, EVP_BytesToKey, MD5 |
| `openssl-3descbc-md5` | 3DES-CBC, EVP_BytesToKey, MD5 |
| `openssl-bfcbc-md5` | Blowfish-CBC, EVP_BytesToKey, MD5 |
| `openssl-aes256cbc-pbkdf2-sha256-1000` | AES-256-CBC, PBKDF2-HMAC-SHA256, 1000 iterations |
| `openssl-aes256cbc-pbkdf2-sha256-10000` | AES-256-CBC, PBKDF2-HMAC-SHA256, 10,000 iterations |
| `openssl-aes256cbc-pbkdf2-sha256-100000` | AES-256-CBC, PBKDF2-HMAC-SHA256, 100,000 iterations |
| `openssl-aes128cbc-pbkdf2-sha256-1000` | AES-128-CBC, PBKDF2-HMAC-SHA256, 1000 iterations |

The OpenSSL container header does not identify the key derivation or cipher
size. When the format is unknown, the tool therefore tests all matching plans.
Use `--plan-id` when that information is known.

## Requirements

- Linux
- OpenSSL development headers and `libcrypto`
- A C compiler
- Optional: `curl` or `wget` for remote wordlists

Install the OpenSSL development package on Debian/Ubuntu with:

```sh
sudo apt install build-essential clang libssl-dev curl
```

## Build

For the best available SIMD/AES acceleration:

```sh
clang -O3 -march=native -pthread -Wno-deprecated-declarations \
  -o baby_brute littlebabybruteforcer.c -lcrypto
```

GCC may be used instead:

```sh
gcc -O3 -march=native -pthread -Wno-deprecated-declarations \
  -o baby_brute littlebabybruteforcer.c -lcrypto
```

On ARM64, OpenSSL/OpenSSL 3.x and the compiler determine whether AES and SHA
crypto extensions are used. For an ARM crypto build:

```sh
clang -O3 -march=armv8-a+crypto -pthread -o baby_brute \
  littlebabybruteforcer.c -lcrypto
```

## Usage

```text
./baby_brute <file> [wordlist-url-or-file ...]
./baby_brute --info <file>
./baby_brute --list-plans
./baby_brute --plan-id <id> <file> [wordlist-url-or-file ...]
./baby_brute --plans all <file> [wordlist-url-or-file ...]
./baby_brute --iterations N <file> [wordlist-url-or-file ...]
./baby_brute --resume <file> [wordlist-url-or-file ...]
./baby_brute --self-test
./baby_brute --bench
```

With no file argument, the program prompts for the backup path.

### Inspect a backup

```sh
./baby_brute --info backup.enc
```

This reports the file size, container header, salt, ciphertext length, and
candidate plans. It also runs a small built-in-password diagnostic.

### Automatic recovery

```sh
./baby_brute backup.enc
```

Default mode first tests common built-in passwords against the detected plans.
If none matches, it asks for wordlist URLs or local file paths, then tries those
paths against every matching plan.

You can provide one or more wordlists directly:

```sh
./baby_brute backup.enc ./passwords.txt https://example.org/passwords.txt
```

Local paths and remote URLs are supported. Remote downloads use `curl` first,
with `wget` as a fallback.

### Pin a known plan

List available plan IDs:

```sh
./baby_brute --list-plans
```

Use the exact known format:

```sh
./baby_brute --plan-id openssl-aes256cbc-sha256 \
  backup.enc ./passwords.txt
```

`--plan-id` skips plan ambiguity and only runs against the selected plan.

### Try every matching plan

```sh
./baby_brute --plans all backup.enc ./passwords.txt
```

This is equivalent to the automatic fallback behavior for the wordlist phase.

### Override PBKDF2 iterations

By default, PBKDF2 plan registration sweeps 1,000, 10,000, and 100,000
iterations. Override that with:

```sh
./baby_brute --iterations 10000 backup.enc ./passwords.txt
```

The override registers only one AES-256-CBC/PBKDF2-HMAC-SHA256 plan with the
specified iteration count.

### Resume work

While processing wordlists, the tool saves progress to
`.arris_brute.resume` in the current working directory:

```text
<plan-id> <wordlist-index>
```

Resume with the same backup and wordlist arguments:

```sh
./baby_brute --resume backup.enc ./passwords.txt
```

## Built-in passwords

The first recovery phase tests these vendor/default candidates:

```text
Sercomm  6  Arris  arris  ARRIS  password  admin
router  Router  root  1234  12345  123456  12345678
admin123  password123  ArrisRouter  sercomm
Motorola  motorola  MOTO  moto
Comcast  comcast  XFinity  xfinity
spectrum  Spectrum  cox  Cox  charter  Charter
wireless  Wireless  WIRELESS  WiFi  wifi  WIFI
home  Home  setup  Setup  support  Support
service  Service  default  Default  guest  Guest
changeme
```

## Output

On success, the tool writes the following files to the current directory:

- `decrypted_backup.bin` - decrypted plaintext
- `found_password.txt` - recovered password and matching plan ID

The tool prints hardware acceleration and thread information, container and
plan details, live candidate progress, and the matching plan on success.

## Performance and validation

The implementation uses the OpenSSL EVP API and native AES-NI or ARM AES
acceleration where available. It derives keys for EVP_BytesToKey and PBKDF2
plans, checks block padding, and validates plaintext structure.

The hardware detector reports available CPU features and uses an estimated
thread count based on the machine configuration. A password candidate is
considered found only after plan and plaintext validation.

Run the included crypto checks with:

```sh
./baby_brute --self-test
```

Run an MD5 KDF SIMD throughput comparison with:

```sh
./baby_brute --bench
```

## Authorization and responsible use

Only use this tool against encrypted files you own or are authorized to test.
The speed of a brute-force attempt can be substantial; protect systems from
uncontrolled process suspension, and obtain permission before testing backups
that belong to another person or organization.

## License

This project is distributed under the GNU General Public License v3.0. See
[`LICENSE`](LICENSE) for the full license text.
