# sixdigits

A tiny terminal program that makes two-factor login codes.

[Download it](https://10fra.github.io/sixdigits/), unzip it, and put it on your `PATH`.

```text
sixdigits add github      add a site
sixdigits github          show its code
sixdigits                 list your sites
sixdigits remove github   remove a site
```

To add a site, paste the key it shows next to its QR code. Your keys are saved in `~/.sixdigits`, encrypted with a passphrase. Pick a long one, because the encryption hasn't been audited.

If your computer blocks it on a Mac, run `xattr -d com.apple.quarantine sixdigits`. On Windows, choose **More info**, then **Run anyway**.

To build it yourself, install Zig 0.17 and run `./build.sh`.

[MIT license](LICENSE)
