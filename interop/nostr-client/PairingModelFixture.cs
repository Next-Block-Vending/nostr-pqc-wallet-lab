using System.Text.Json;
using System.Text.Json.Serialization;
using Newtonsoft.Json;
using Nostr.Client.Keys;
using STJ = System.Text.Json.JsonSerializer;

internal static class PairingModelFixture
{
    internal static void CheckOfferCutoff()
    {
        var window = new ServicePairing.OfferWindow(1000, 1010);
        foreach (long accepted in new long[] {1000, 1009}) window.RequireCurrent(accepted);
        foreach (long refused in new long[] {999, 1010, 1011})
        {
            try { window.RequireCurrent(refused); } catch (InvalidDataException) { continue; }
            throw new InvalidDataException("Unexpected offer cutoff");
        }
        Console.WriteLine("""{"offerCutoffChecks":5}""");
    }
    // Build credential-bearing strings only inside the disposable client process. No component logs this object.
    internal static ExtendedPairing Create(string name, NostrPrivateKey signer, string service, string relay, string reference)
    {
        var wrong = NostrPrivateKey.GenerateNew();
        var uriService = name == "model-uri-service" ? wrong.DerivePublicKey().Hex : service;
        var uriRelay = name == "model-uri-relay" ? relay + "/other" : relay;
        var uriSecret = name == "model-uri-secret" ? wrong.Hex : signer.Hex;
        var model = new ExtendedPairing {
            Pubkey = name == "model-client" ? wrong.DerivePublicKey().Hex : signer.DerivePublicKey().Hex,
            Wallet = "synthetic wallet label", Secret = name == "model-stored-secret" ? wrong.Hex : signer.Hex,
            PairingUri = "nostr+walletconnect://" + uriService + "?relay=" + Uri.EscapeDataString(uriRelay) + "&secret=" + uriSecret,
            PairingQrCodeUrl = "fixture-qr-redaction-sentinel",
            PqCapabilityRef = name is "model-legacy" or "model-absent" ? null : name == "model-reference" ? "unrelated-reference" : reference
        };
        if (name == "model-duplicate-relay") model.PairingUri += "&relay=" + Uri.EscapeDataString(relay);
        if (name == "model-uri-scheme") model.PairingUri = model.PairingUri.Replace("nostr+walletconnect:", "https:", StringComparison.Ordinal);
        if (name == "model-loss")
        {
            var old = STJ.Deserialize<FiveFieldPairing>(STJ.Serialize(model))!;
            return STJ.Deserialize<ExtendedPairing>(STJ.Serialize(old))!;
        }
        return STJ.Deserialize<ExtendedPairing>(STJ.Serialize(model))!;
    }

    internal static void CheckSerializers()
    {
        var signer = NostrPrivateKey.GenerateNew();
        var x = Create("model-valid", signer, NostrPrivateKey.GenerateNew().DerivePublicKey().Hex, "ws://127.0.0.1:1", "opaque-fixture-ref");
        var old = STJ.Deserialize<FiveFieldPairing>(STJ.Serialize(x))!;
        bool Same(FiveFieldPairing o) => o.Pubkey == x.Pubkey && o.Wallet == x.Wallet && o.Secret == x.Secret &&
            o.PairingUri == x.PairingUri && o.PairingQrCodeUrl == x.PairingQrCodeUrl;
        static void Check(bool ok) { if (!ok) throw new InvalidDataException("Serializer check refused"); }
        string oldJson = STJ.Serialize(old), extendedJson = STJ.Serialize(x);
        var newReader = STJ.Deserialize<ExtendedPairing>(oldJson)!;
        Check(Same(newReader) && newReader.PqCapabilityRef is null && STJ.Serialize(newReader) == oldJson);
        var olderReader = STJ.Deserialize<FiveFieldPairing>(extendedJson)!;
        Check(Same(olderReader) && !STJ.Serialize(olderReader).Contains("PqCapabilityRef"));
        var strict = new JsonSerializerOptions { UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow };
        Check(STJ.Deserialize<ExtendedPairing>(extendedJson, strict)?.PqCapabilityRef == x.PqCapabilityRef);
        bool refused = false;
        try { _ = STJ.Deserialize<FiveFieldPairing>(extendedJson, strict); } catch (System.Text.Json.JsonException) { refused = true; }
        Check(refused);
        var modern = JsonConvert.DeserializeObject<ExtendedPairing>(oldJson)!;
        Check(Same(modern) && modern.PqCapabilityRef is null && !JsonConvert.SerializeObject(modern).Contains("PqCapabilityRef"));
        var older = JsonConvert.DeserializeObject<FiveFieldPairing>(extendedJson)!;
        Check(Same(older) && !JsonConvert.SerializeObject(older).Contains("PqCapabilityRef"));
        var settings = new JsonSerializerSettings { MissingMemberHandling = MissingMemberHandling.Error };
        Check(JsonConvert.DeserializeObject<ExtendedPairing>(extendedJson, settings)?.PqCapabilityRef == x.PqCapabilityRef);
        refused = false;
        try { _ = JsonConvert.DeserializeObject<FiveFieldPairing>(extendedJson, settings); } catch (JsonSerializationException) { refused = true; }
        Check(refused);
        Console.WriteLine(STJ.Serialize(new { oldFields = 5, serializers = new[] { "System.Text.Json", "Newtonsoft.Json" },
            oldFieldsPreserved = true, optionalOmittedWhenNull = true, defaultReaderDropsUnknown = true,
            strictOldReaderRejectsUnknown = true, strictNewReaderRetainsReference = true }));
    }
}
