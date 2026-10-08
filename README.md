# sixdigits

A tiny terminal program that makes two-factor login codes.

[Download it](https://10fra.github.io/sixdigits/) and put it on your `PATH`.

```text
sixdigits add github      add a site
sixdigits github          show its code
sixdigits                 list your sites
sixdigits remove github   remove a site
```

The download with a screen does all of this too, and plain `sixdigits` shows every code at once. Type to find a site and press Enter to pick it. Most terminals also copy the code. Press Esc to quit.

To add a site, paste the key it shows next to its QR code. Your keys are saved in `~/.sixdigits`, encrypted with a passphrase. Pick a long one, because the encryption hasn't been audited.

If your Mac blocks it, run `xattr -d com.apple.quarantine sixdigits`. On Windows, choose **More info**, then **Run anyway**.

To build it yourself, install Zig 0.17 and zip, then run `./build.sh`.

[MIT license](LICENSE)
