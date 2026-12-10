# Nostr PQC Wallet Lab

Can a Nostr Wallet Connect client require post-quantum protection for a read-only wallet request and keep that promise after a key rotation, an old client saving the pairing, or a reply arriving late? This repository lets you test those cases with a .NET client, a JavaScript wallet fixture and a local relay. It generates disposable keys and returns synthetic regtest data for `get_info`.

## Build and run

Start in the root of a fresh checkout on **Linux x64 or Windows x64**. Install the .NET 10 SDK, Node.js 24 with npm, Python 3 and `tar`. A minimal Linux image also needs the SDK's native dependencies, including ICU. The CI configuration pins the SDK to 10.0.405 and Node to 24.24.0. On Linux distributions that name the Python executable `python3`, use that name in the commands below. [Microsoft SDK](https://dotnet.microsoft.com/en-us/download/dotnet/10.0) · [Linux dependencies](https://learn.microsoft.com/en-us/dotnet/core/install/linux-scripted-manual#dependencies) · [Node.js 24](https://nodejs.org/dist/v24.24.0/)

```sh
python verify.py
```

The runner restores the locked packages from npm and NuGet, fetches the pinned Alby SDK and NAK relay, verifies the tool digests, builds the .NET projects in Release, and runs the tests. Allow loopback sockets while the tests run. A first build requires internet access to public package and release servers. The fixture provides the wallet, relay and keys.

To provision dependencies first and replay the tests offline, keep the same checkout and state directory for both commands.

```sh
python verify.py --prepare-only --state-dir .verify
python verify.py --test-only --state-dir .verify
```

## What the tests establish

| Question | Evidence to look for |
| --- | --- |
| Does the .NET implementation agree on the bytes signed by a Nostr event? | The public NIP-01 tests exercise canonical UTF-8, event IDs and BIP-340 signature verification. |
| Does the receiver require the enrolled signer and the correct request? | Of seven fixed inputs, only the signed request and its matching reply pass. The same harness can generate fresh inputs. [Fixed vectors](interop/admission-cases.json) |
| Can an old client silently drop the protection requirement? | Pairing tests round-trip serialized records. A separately supplied policy preserves required protection when a field disappears. Ten missing or conflicting configurations publish zero requests. |
| What if an offer expires or enrollment changes? | Five boundary checks cover the offer cutoff. Lifecycle tests cover rotation, rollback and revocation, including a reply arriving after revocation. |

The experiment retains the `nextblock-pilot-v1` wire identifier because it is covered by both signatures in the fixed vectors. It uses standard Nostr event IDs and outer signatures, and adds an ML-DSA-65 proof and a hybrid encrypted envelope. Ordinary NIP-47 clients do not negotiate this experimental profile. The NIP-04 comparison is a compatibility fixture. The protected path requires separate enrollment and an independently trusted current checkpoint. [NIP-01](https://github.com/nostr-protocol/nips/blob/master/01.md) · [NIP-47](https://github.com/nostr-protocol/nips/blob/master/47.md) · [BIP-340](https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki)

The evidence covers a loopback `get_info` exchange. Payment authorization, production key custody, traffic metadata protection and independent cryptographic review are outside the scope of the tests. See the [dependency and source notes](THIRD-PARTY.md) for the components used in this experiment.

## License

The lab's original code is licensed under the GNU General Public License, version 3 only (SPDX identifier `GPL-3.0-only`). Third-party packages and the BIP-340 verification vectors retain their upstream licenses. [License text](LICENSE) and [third-party notices](THIRD-PARTY.md).
