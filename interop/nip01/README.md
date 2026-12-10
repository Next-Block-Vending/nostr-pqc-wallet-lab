# NIP-01 event verification

The two C# source files implement the typed event calls used by this lab. The event ID is the lowercase SHA-256 of the compact UTF-8 array `[0,pubkey,created_at,kind,tags,content]`. Verification recomputes that ID before passing the 32-byte digest, x-only public key and Schnorr signature to NBitcoin.Secp256k1. The library performs BIP-340 arithmetic and rejects invalid keys and signatures. [NIP-01 at the checked revision](https://github.com/nostr-protocol/nips/blob/98b57cf3e76f5de64a563350d437328e5d7a8f73/01.md#events-and-signatures) · [BIP-340 verification](https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki#verification) · [Public verification library](https://www.nuget.org/packages/NBitcoin.Secp256k1/4.0.5)

The writer leaves Unicode scalars in their supplied order and normalization. It emits NIP-01's short escapes for quotation mark, backslash, newline, carriage return, tab, backspace and form feed. For the remaining U+0000–001F controls it uses lowercase six-character JSON escapes, which keep the preimage valid JSON and match JavaScript's `JSON.stringify`. It refuses unpaired UTF-16 surrogates. An empty list of tags is valid. Each tag must contain at least one string. The lab uses nonnegative timestamps through the maximum exact JavaScript integer and kinds from 0 to 65535. Wire parsing, duplicate-member checks, raw input size limits and application policy belong to the calling layer. [JSON string grammar](https://www.rfc-editor.org/rfc/rfc8259.html#section-7) · [NIP-01 tags](https://github.com/nostr-protocol/nips/blob/98b57cf3e76f5de64a563350d437328e5d7a8f73/01.md#tags)

The standalone test executable checks all 15 official BIP-340 verification vectors with 32-byte messages. It also checks seven synthetic events generated with the public `nostr-tools` 2.26.1 package. The reference data includes complete event preimages, IDs and signatures. Corpus cases cover every JSON control byte, literal escape text, Unicode separators, supplementary scalars, normalization, NIP-01 tag shapes, non-ASCII formatting culture and the lab's numeric bounds. The C# checks refuse changed content, an unrelated signature and malformed typed fields. [Pinned BIP-340 vectors](https://github.com/bitcoin/bips/blob/200f9b26fe0a2f235a2af8b30c4be9f12f6bc9cb/bip-0340/test-vectors.csv) · [Local event-vector generator](tests/generate-events.mjs) · [Assertions](tests/Program.cs)

From the standalone repository root, use the .NET 10 SDK.

```sh
dotnet restore interop/nip01/tests/Nip01Vectors.csproj --locked-mode
dotnet build interop/nip01/tests/Nip01Vectors.csproj -c Release --no-restore
dotnet interop/nip01/tests/bin/Release/net10.0/Nip01Vectors.dll
```

The checked-in vectors allow offline execution after restore. The BIP-340 subset retains only the index, public key, message, signature and expected verification result. Upstream offers the vector data under BSD-2-Clause, MIT or CC0-1.0. This project selects BSD-2-Clause. [Upstream vector license](https://github.com/bitcoin/bips/blob/84a64ec1c6f39e3dd4ddc98a60a772340dd0c2ac/bip-0340.mediawiki#test-vectors-and-reference-code) · [Fixture notice](tests/BIP340-NOTICE.txt)

To refresh the disposable Nostr examples, install the repository's locked Node dependencies and run `node interop/nip01/tests/generate-events.mjs`. This changes the random test key and recorded IDs.
