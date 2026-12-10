# Sources and dependencies

The NIP-01 event serializer and signature verifier in [interop/nip01](interop/nip01) implement the published event rules. The verifier delegates secp256k1 operations to the public NBitcoin.Secp256k1 package. The project also contains a .NET adapter, a JavaScript wallet fixture and synthetic signed test inputs. The fixed data includes public keys, signatures, ciphertext and expected results. Fresh tests generate their own disposable secrets.

| Component | Purpose | Upstream license |
| --- | --- | --- |
| [Nostr.Client](https://www.nuget.org/packages/Nostr.Client/2.1.0) | .NET Nostr client | Apache-2.0 |
| [NBitcoin.Secp256k1](https://www.nuget.org/packages/NBitcoin.Secp256k1/4.0.5) | BIP-340 signature verification | MIT |
| [BouncyCastle.Cryptography](https://www.nuget.org/packages/BouncyCastle.Cryptography/2.7.0) | .NET post-quantum primitives | MIT |
| [@nostr-wot/pq](https://www.npmjs.com/package/@nostr-wot/pq/v/1.0.0) | JavaScript hybrid encryption | GPL-3.0-only |
| [nostr-tools](https://www.npmjs.com/package/nostr-tools/v/2.26.1) | JavaScript event creation and independent verification | Unlicense |
| [Alby SDK](https://www.npmjs.com/package/@getalby/sdk/v/9.0.0) | Wallet Connect client fixture | MIT |
| [NAK](https://github.com/fiatjaf/nak/tree/v0.22.3) | Local Khatru relay | Unlicense |

The runner downloads these components during setup. Resolved dependency versions and hashes are recorded in the npm and NuGet lockfiles. Upstream distributions include their respective notices.

The BIP-340 test fixture copies only the index, public key, 32-byte message, signature and expected result from the public test vectors. Upstream offers the test data under CC0-1.0, MIT or BSD-2-Clause. This fixture uses BSD-2-Clause. The [notice](interop/nip01/tests/BIP340-NOTICE.txt) accompanies the vector data. [Vector data at the source revision](https://github.com/bitcoin/bips/blob/200f9b26fe0a2f235a2af8b30c4be9f12f6bc9cb/bip-0340/test-vectors.csv) · [Vector license](https://github.com/bitcoin/bips/blob/84a64ec1c6f39e3dd4ddc98a60a772340dd0c2ac/bip-0340.mediawiki#test-vectors-and-reference-code)
