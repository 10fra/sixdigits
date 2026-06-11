# sixdigits

A tiny terminal program that makes two-factor login codes. Your keys stay in one encrypted text file, small enough to paste into a password store.

[Download version 1.0](https://10fra.github.io/sixdigits/)

| System | Program size in bytes |
|---|---|
| macOS, Apple silicon | 16,872 |
| Windows, 64-bit | 5,632 |
| Linux, 64-bit Intel or AMD | 4,090 |

The program uses no library beyond what each operating system requires.

## Install

Unzip the download and move the program to a folder on your `PATH`.

The program isn't signed, so macOS and Windows block it at first. On macOS, run `xattr -d com.apple.quarantine sixdigits`. On Windows, choose **More info**, then **Run anyway**.

## Use

```text
sixdigits add github      add a site, then show its code
sixdigits github          show the code
sixdigits                 list the sites
sixdigits remove github   remove a site
```

When a site offers two-factor login, choose the option to enter the key by hand. Run `sixdigits add` with a name for the site. Then paste the key, which stays hidden.

The site must use standard codes: SHA-1, six digits, and 30 seconds.

Your keys are stored in `.sixdigits` in your home folder. To use another file, set the `SIXDIGITS_FILE` environment variable. Remember to copy the file again after you add or remove a site.

Choose a long passphrase and keep it safe. A short one is easier to guess, and a lost one locks the file for good. Nobody has audited the encryption.

## Build and test

1. Install Zig 0.17. On a Mac, also install the Xcode command-line tools.
2. Run `./build.sh`.
3. Run `python3 test_end_to_end.py build/mac/sixdigits`, or give the path of another program. To test the Windows program, add `wine` as the last argument.

## File format

The file is Base32 text. It decodes to three fields:

1. A random salt of 16 bytes, which is new for every save.
2. The ciphertext.
3. An authentication tag of 16 bytes.

The key is PBKDF2-HMAC-SHA1 of the passphrase and salt, with 2,097,152 rounds and 20 bytes of output. The keystream is HMAC-SHA1 of a block number. Block numbers start at zero and use four little-endian bytes. Combine the keystream and ciphertext with XOR to get the plaintext. The tag is the first 16 bytes of HMAC-SHA1 over the salt and ciphertext.

The plaintext holds one record per site: name length in one byte, secret length in one byte, name, and secret. `test_end_to_end.py` contains a second implementation in Python.

## License

[MIT](LICENSE)
