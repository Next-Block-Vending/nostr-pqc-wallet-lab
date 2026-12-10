using System.Text;
using System.Text.Json;
using System.Security.Cryptography;
using Nostr.PqcLab.Messages;
using Nostr.PqcLab.Protocol;
using Nostr.Client.Client;
using Nostr.Client.Communicator;
using Nostr.Client.Json;
using Nostr.Client.Messages;
using Nostr.Client.Requests;

internal static class PublishedClient
{
    public static async Task<int> Main(string[] args)
    {
        string stage = "identity";
        try
        {
            if (args is ["--check-pairing-json"]) { PairingModelFixture.CheckSerializers(); return 0; }
            if (args is ["--check-offer-cutoff"]) { PairingModelFixture.CheckOfferCutoff(); return 0; }
            string? policyFile = null;
            if (args.Length >= 2 && args[^2] == "--pairing-policy")
            {
                policyFile = args[^1];
                args = args[..^2];
            }
            using var stdin = Console.OpenStandardInput();
            Recipient peer;
            if (args.Length == 0) peer = new Recipient();
            else if (args is ["--stored-signer", "create" or "open", var path, var slot])
            {
                var wrapping = new byte[32];
                try
                {
                    stdin.ReadExactly(wrapping);
                    peer = args[1] == "create" ? SignerStore.Create(path, Convert.FromHexString(slot), wrapping) :
                        SignerStore.Open(path, Convert.FromHexString(slot), wrapping);
                }
                finally { CryptographicOperations.ZeroMemory(wrapping); }
            }
            else throw new InvalidDataException();
            var signer = peer.PackageKey();
            if (signer.DerivePublicKey().Hex != peer.Pubkey) throw new InvalidDataException();
            Console.WriteLine(JsonSerializer.Serialize(new { pubkey = peer.Pubkey, kem = peer.KemPublic, signingSpki = peer.SigningSpki }));
            using var configReader = new StreamReader(stdin, new UTF8Encoding(false, true), false);
            using var config = JsonDocument.Parse(await configReader.ReadLineAsync() ?? throw new EndOfStreamException());
            var cfg = config.RootElement;
            stage = "pairing";
            string mode, service, relay;
            ServicePairing? pairing;
            Action? requireCurrent = null;
            long? generation = null;
            bool hasPolicy = cfg.TryGetProperty("localPolicy", out var policy);
            if (policyFile is not null)
            {
                if (hasPolicy) throw new InvalidDataException("Ambiguous local policy source");
                policy = ServiceEnrollment.ReadFile(policyFile);
                hasPolicy = true;
            }
            bool hasRecord = cfg.TryGetProperty("pairingRecord", out var record);
            bool isFixture = cfg.TryGetProperty("syntheticPairingCase", out var scenario);
            if (policyFile is not null && (isFixture || cfg.TryGetProperty("modelReference", out _) ||
                (cfg.TryGetProperty("enrollment", out var suppliedEnrollment) && suppliedEnrollment.ValueKind == JsonValueKind.String)))
                throw new InvalidDataException("Unexpected fixture or filesystem input");
            if (hasPolicy || hasRecord || isFixture || cfg.TryGetProperty("enrollment", out _) || cfg.TryGetProperty("modelReference", out _))
            {
                if (!hasPolicy || hasRecord == isFixture) throw new InvalidDataException("Incomplete or ambiguous pairing configuration");
                var model = hasRecord ? PairingModel.ReadRecord(record) : PairingModelFixture.Create(scenario.GetString()!, signer,
                    cfg.GetProperty("service").GetString()!, cfg.GetProperty("relay").GetString()!, cfg.GetProperty("modelReference").GetString()!);
                var destination = PairingModel.Resolve(model, peer.Pubkey, policy, cfg);
                service = destination.Service;
                relay = destination.Relay;
                pairing = destination.Protected;
                requireCurrent = destination.RequireCurrent;
                generation = destination.Generation;
                mode = pairing is null ? "native" : "service-pq";
                if ((cfg.TryGetProperty("service", out var suppliedService) && suppliedService.GetString() != service) ||
                    (cfg.TryGetProperty("relay", out var suppliedRelay) && suppliedRelay.GetString() != relay) ||
                    (cfg.TryGetProperty("mode", out var suppliedMode) && suppliedMode.GetString() != mode))
                    throw new InvalidDataException("Inconsistent pairing configuration");
            }
            else
            {
                service = cfg.GetProperty("service").GetString()!;
                relay = cfg.GetProperty("relay").GetString()!;
                mode = cfg.TryGetProperty("mode", out var selection) ? selection.GetString()! : "native";
                pairing = mode switch {
                    "native" when !cfg.TryGetProperty("pairing", out _) => null,
                    "service-pq" => ServicePairing.Read(cfg, service, relay),
                    _ => throw new InvalidDataException("Unknown profile")
                };
            }
            if (service.Length != 64 || !service.All(char.IsAsciiHexDigitLower)) throw new InvalidDataException();
            var url = new Uri(relay);
            if (url.Scheme != "ws" || url.Host != "127.0.0.1" || url.UserInfo != "" || url.Fragment != "") throw new InvalidDataException();
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(6));
            var limit = deadline.Token;
            using var communicator = new NostrWebsocketCommunicator(url) { IsReconnectionEnabled = false };
            using var client = new NostrWebsocketClient(communicator, null);
            stage = "discovery";
            await communicator.Start().WaitAsync(limit);
            var offer = await PackageWire.Receive(client, new NostrFilter { Authors = [service], Kinds = [(NostrKind)13194], Limit = 1 }, limit);
            NostrEvent request;
            ServicePairing.OfferWindow? offerWindow = null;
            if (pairing is not null)
            {
                offerWindow = pairing.VerifyOffer(offer, DateTimeOffset.UtcNow.ToUnixTimeSeconds());
                request = peer.GetInfoRequest(pairing, signer);
            }
            else
            {
                PackageWire.VerifyOuter(offer, service, 13194);
                if (offer.Content?.Split(' ').Contains("get_info") != true) throw new InvalidDataException();
                request = PackageWire.LegacyRequest(offer, signer, service);
            }
            stage = "response";
            var reply = await PackageWire.Response(client, request, service, peer.Pubkey, limit, () => {
                requireCurrent?.Invoke();
                offerWindow?.RequireCurrent(DateTimeOffset.UtcNow.ToUnixTimeSeconds());
            });
            requireCurrent?.Invoke();
            PackageWire.VerifyResponse(reply, service, request.Id!, peer.Pubkey);
            string text;
            if (pairing is null)
            {
                text = PackageWire.LegacyOpen(reply, signer);
            }
            else
            {
                using var wire = JsonDocument.Parse(NostrJson.Serialize(reply)!);
                if (!Admission.Accepts(wire.RootElement, new PeerPolicy(service, pairing.SigningSpki, peer.Pubkey, 23195, request.Id)))
                    throw new InvalidDataException("Protected response refused");
                text = peer.OpenContent(reply.Content!, service);
            }
            var output = PackageWire.Result(text);
            requireCurrent?.Invoke();
            Console.WriteLine(JsonSerializer.Serialize(new { accepted = true, mode, generation, request = request.Id, reply = reply.Id, result = output }));
            return 0;
        }
        catch (Exception)
        {
            Console.WriteLine(JsonSerializer.Serialize(new { accepted = false, stage }));
            return 1;
        }
    }
}
