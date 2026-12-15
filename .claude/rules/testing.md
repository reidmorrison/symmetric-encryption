---
paths:
  - "test/**"
---

# Writing tests

Two things to know before writing tests here:

- `SymmetricEncryption.cipher` is module-level global state. Anything that calls `Config.load!` (directly, or through the CLI) replaces the ciphers `test_helper` set up and breaks whichever file runs next, since Minitest randomizes order. Save and restore `cipher` and `secondary_ciphers` around such tests, as [cli_test.rb](../../test/cli_test.rb) does.
- Minitest rejects `let` names that begin with `test` or that shadow a `Minitest::Spec` method (`value`, `name`, ...). That is why the existing helpers are named `the_test_path`, `the_config_file_name`, and so on.

The cloud keystores are covered offline by the `*_stubbed_test.rb` files, which need no credentials and make no network calls:

- AWS uses the SDK's own response stubbing (`Aws.config[:stub_responses]`). Prefer this over hand-written mocks: request parameters are still validated against the real KMS API model, so a misnamed argument fails the test.
- Cloud KMS has no equivalent, so [keystore/gcp_stubbed_test.rb](../../test/keystore/gcp_stubbed_test.rb) replaces the client with a stub that returns the real response protobufs and records the request arguments.

The suite also runs on JRuby in CI. Its `openssl` is JRuby-OpenSSL, so a test that passes on MRI can still fail there:

- `OpenSSL::Random.random_bytes` hands out at most 32 KB a call. Use `SecureRandom.random_bytes` for more.
- There is no `chacha20-poly1305`. Use `aes-128-gcm` where a test needs an authenticated cipher other than `aes-256-gcm`.
- A GCM cipher's `update` returns nothing until `final`, so a test cannot take a keystream from it. Compute one from `aes-256-ecb` instead, as [authenticated_cipher_test.rb](../../test/authenticated_cipher_test.rb) does.
