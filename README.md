# Authenticated Encryption

> [!WARNING]
> **This library is frozen, and AppVeyor is going away.**
>
> This repository isn't actively maintained. Its last change was in 2020. Consumers use the versions that are already published (latest: **2.0.0** on nuget.org), and there are no plans for new releases.
>
> It used to be built and published by AppVeyor, which Trustpilot is retiring. It now builds with GitHub Actions instead (`.github/workflows/pushes.yaml`), so a new version can still be released if a change is ever needed: merging a `fix:` or `feat:` commit to `master` publishes a new version of `AuthenticatedEncryption`. Publishing to nuget.org also needs a `NUGET_ORG_API_KEY` repository secret, with an API key that can push the `AuthenticatedEncryption` package. Until it's set, the workflow builds and tests but doesn't publish.

This library combines the .NET built-in AES and HMAC algorithms to provide an easy-to-use interface for doing authenticated encryption.
The library is based on this Gist by James Tuley: https://gist.github.com/jbtule/4336842, but modified slightly to only support the key based versions. Also it does not use the GCM version currently, so there are no external dependencies.

## Installation

Install via [NuGet](http://www.nuget.org/packages/AuthenticatedEncryption/):

```
Install-Package AuthenticatedEncryption
```

## More information

The library consists of a single static class. This makes it very easy to use. It uses [Authenticated Encryption with Associated Data (AEAD)](https://en.wikipedia.org/wiki/Authenticated_encryption), using the approach called “Encrypt then MAC” (EtM). It uses one key for the encryption part (cryptkey) and another key for the MAC part (authkey).

This is a simple example of encrypting and decrypting some string:

```c#
using AuthenticatedEncryption;

const string Input = "this is a test input string";
var cryptKey = Encryption.NewKey();
var authKey = Encryption.NewKey();

var cipherText = Encryption.Encrypt(Input, cryptKey, authKey);
var plainText = Encryption.Decrypt(cipherText, cryptKey, authKey);
```

## Maintainer(s)

- [Søren Pedersen (@spewu)](https://github.com/spewu)
