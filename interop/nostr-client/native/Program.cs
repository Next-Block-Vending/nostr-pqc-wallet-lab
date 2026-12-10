using System.Text.Json;
using Nostr.Client.Client;
using Nostr.Client.Communicator;
using Nostr.Client.Keys;
using Nostr.Client.Messages;
using Nostr.Client.Requests;

// Exact NuGet-only control. The project has no reference to the PQ pilot.
var signer = NostrPrivateKey.GenerateNew();
string pubkey = signer.DerivePublicKey().Hex;
Console.WriteLine(JsonSerializer.Serialize(new { pubkey }));
using var cfg = JsonDocument.Parse(Console.OpenStandardInput());
string service = cfg.RootElement.GetProperty("service").GetString()!;
var url = new Uri(cfg.RootElement.GetProperty("relay").GetString()!);
if (url.Scheme != "ws" || url.Host != "127.0.0.1" || url.UserInfo != "" || url.Fragment != "") throw new InvalidDataException();
using var communicator = new NostrWebsocketCommunicator(url) { IsReconnectionEnabled = false };
using var client = new NostrWebsocketClient(communicator, null);
using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(6));
var limit = deadline.Token;
await communicator.Start().WaitAsync(limit);
var offer = await PackageWire.Receive(client, new NostrFilter { Kinds = [(NostrKind)13194], Authors = [service], Limit = 1 }, limit);
PackageWire.VerifyOuter(offer, service, 13194);
if (offer.Content?.Split(' ').Contains("get_info") != true) throw new InvalidDataException();
var request = PackageWire.LegacyRequest(offer, signer, service);
var reply = await PackageWire.Response(client, request, service, pubkey, limit);
PackageWire.VerifyResponse(reply, service, request.Id!, pubkey);
var result = PackageWire.Result(PackageWire.LegacyOpen(reply, signer));
Console.WriteLine(JsonSerializer.Serialize(new { accepted = true, mode = "native-only", request = request.Id, reply = reply.Id, result }));
