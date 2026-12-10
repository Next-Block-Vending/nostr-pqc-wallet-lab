using System.Text.Json;
using Nostr.Client.Client;
using Nostr.Client.Keys;
using Nostr.Client.Messages;
using Nostr.Client.Messages.Direct;
using Nostr.Client.Requests;

internal static class PackageWire
{
    internal static async Task<NostrEvent> Receive(NostrWebsocketClient client, NostrFilter filter, CancellationToken limit,
        Action? afterSubscribe = null)
    {
        var ready = new TaskCompletionSource<NostrEvent>(TaskCreationOptions.RunContinuationsAsynchronously);
        string sub = Guid.NewGuid().ToString("N");
        using var events = client.Streams.EventStream.Subscribe(row => {
            if (row.Subscription == sub && row.Event is not null) ready.TrySetResult(row.Event);
        });
        client.Send(new NostrRequest(sub, filter));
        try { afterSubscribe?.Invoke(); return await ready.Task.WaitAsync(limit); }
        finally { client.Send(new NostrCloseRequest(sub)); }
    }

    internal static void VerifyOuter(NostrEvent e, string service, int kind)
    {
        if (e.Pubkey != service || (int)e.Kind != kind || e.Id is null || e.Id != e.ComputeId() || !e.IsSignatureValid())
            throw new InvalidDataException("Outer signature refused");
    }

    internal static NostrEvent LegacyRequest(NostrEvent offer, NostrPrivateKey signer, string service)
    {
        var encryption = offer.Tags?.FindFirstTagValue("encryption");
        if (encryption is not null && !encryption.Split(' ').Contains("nip04")) throw new InvalidDataException();
        return new NostrEvent { Kind = (NostrKind)23194, CreatedAt = DateTime.UtcNow,
            Content = """{"method":"get_info","params":{}}""" }.Encrypt(signer, NostrPublicKey.FromHex(service)).Sign(signer);
    }

    internal static Task<NostrEvent> Response(NostrWebsocketClient client, NostrEvent request, string service, string pubkey, CancellationToken limit,
        Action? beforePublish = null) =>
        Receive(client, new NostrFilter { Authors = [service], Kinds = [(NostrKind)23195], E = [request.Id!], P = [pubkey] },
            limit, () => { beforePublish?.Invoke(); client.Send(new NostrEventRequest(request)); });

    internal static void VerifyResponse(NostrEvent reply, string service, string request, string recipient)
    {
        VerifyOuter(reply, service, 23195);
        if (reply.Tags?.GetEvents() is not [var correlation] || correlation.AdditionalData.FirstOrDefault() != request ||
            reply.Tags.GetProfiles() is not [var tag] || tag.AdditionalData.FirstOrDefault() != recipient) throw new InvalidDataException();
    }

    internal static string LegacyOpen(NostrEvent reply, NostrPrivateKey signer)
    {
        var encrypted = new NostrEncryptedEvent(reply.Content, reply.Tags) { Pubkey = reply.Pubkey };
        return encrypted.DecryptContent(signer) ?? throw new InvalidDataException();
    }

    internal static JsonElement Result(string text)
    {
        using var response = JsonDocument.Parse(text);
        var data = response.RootElement;
        if (data.GetProperty("result_type").GetString() != "get_info" ||
            (data.TryGetProperty("error", out var error) && error.ValueKind != JsonValueKind.Null) ||
            !data.GetProperty("result").GetProperty("methods").EnumerateArray().Any(v => v.GetString() == "get_info")) throw new InvalidDataException();
        return data.GetProperty("result").Clone();
    }
}
