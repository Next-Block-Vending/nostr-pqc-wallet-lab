using System.Text.Json;
using Nostr.PqcLab.Protocol;

// Offline fixture runner. Input supplies the test's public pins separately from the event.
using var document = JsonDocument.Parse(Console.OpenStandardInput());
foreach (var row in document.RootElement.EnumerateArray())
{
    var policy = row.GetProperty("policy").Deserialize<PeerPolicy>()!;
    Console.WriteLine(Admission.Accepts(row.GetProperty("event"), policy) ? "accept" : "reject");
}
