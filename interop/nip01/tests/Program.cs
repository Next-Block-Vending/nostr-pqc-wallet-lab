using System.Globalization;
using System.Text;
using System.Text.Json;
using Nostr.PqcLab.Nip01;

CultureInfo.CurrentCulture = CultureInfo.GetCultureInfo("ar-EG");
static void Check(bool success, string scenario)
{
    if (!success) throw new InvalidDataException(scenario);
}
static JsonDocument Asset(string name) => JsonDocument.Parse(File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, name)));
using var bip = Asset("bip340-checks.json");
foreach (var row in bip.RootElement.EnumerateArray())
{
    bool actual = Nip01EventVerifier.VerifyHash(row.GetProperty("publicKey").GetString()!, row.GetProperty("message").GetString()!,
        row.GetProperty("signature").GetString()!);
    Check(actual == row.GetProperty("valid").GetBoolean(), "BIP-340 vector " + row.GetProperty("index").GetInt32());
}
using var events = Asset("nostr-events.json");
var identifiers = new Dictionary<string,string>();
foreach (var vector in events.RootElement.EnumerateArray())
{
    string name = vector.GetProperty("name").GetString()!;
    var e = vector.GetProperty("event");
    string key = e.GetProperty("pubkey").GetString()!, id = e.GetProperty("id").GetString()!, signature = e.GetProperty("sig").GetString()!;
    long time = e.GetProperty("created_at").GetInt64();
    int kind = e.GetProperty("kind").GetInt32();
    string[][] tags = e.GetProperty("tags").Deserialize<string[][]>()!;
    string content = e.GetProperty("content").GetString()!;
    string reference = vector.GetProperty("preimage").GetString()!;
    Check(Nip01EventVerifier.Preimage(key, time, kind, tags, content) == reference, name + " preimage");
    Check(Nip01EventVerifier.ComputeEventId(key, time, kind, tags, content) == id, name + " ID");
    Check(Nip01EventVerifier.VerifyIdAndSignature(id, key, time, kind, tags, content, signature, out _), name + " verification");
    Check(!Nip01EventVerifier.VerifyIdAndSignature(id, key, time, kind, tags, content + ".", signature, out _), name + " changed content");
    Check(!Nip01EventVerifier.VerifyIdAndSignature(id, key, time, kind, tags, content, new string('0',128), out _), name + " unrelated signature");
    identifiers.Add(name,id);
}
Check(identifiers["precomposed"] != identifiers["decomposed"], "normalization preserved");

var sample = events.RootElement[0].GetProperty("event");
var pk = sample.GetProperty("pubkey").GetString()!;
var validId = sample.GetProperty("id").GetString()!;
var sig = sample.GetProperty("sig").GetString()!;
bool Refuses(string? id = null, string? key = null, long time = 0, int kind = 0, string[][]? tags = null,
    string content = "", string? signature = null) =>
    !Nip01EventVerifier.VerifyIdAndSignature(id ?? validId,key ?? pk,time,kind,tags ?? [],content,signature ?? sig,out _);
Check(Refuses(id: validId.ToUpperInvariant()) && Refuses(key: pk.ToUpperInvariant()) && Refuses(signature: sig.ToUpperInvariant()), "lowercase wire hex");
Check(Refuses(id: "0") && Refuses(key: "00") && Refuses(signature: "11"), "width of hex fields");
Check(Refuses(time: -1) && Refuses(time: 9007199254740992) && Refuses(kind: -1) && Refuses(kind: 65536), "numeric profile limits");
Check(Refuses(tags: [[]]) && Refuses(tags: [null!]) && Refuses(tags: [["p",null!]]), "nested tag shape");
Check(Refuses(content: "\ud800") && Refuses(content: "\udfff") && Refuses(tags: [["x","\ud800"]]), "UTF-16 surrogate refusal");
static void RejectsMalformed(Action action, string label)
{
    try { action(); }
    catch (ArgumentException) { return; }
    throw new InvalidDataException(label);
}
var malformed = new (string Label, string Key, long Time, int Kind, string[][] Tags, string Content)[]
{
    ("short key", "aa", 0, 0, [], ""),
    ("uppercase key", pk.ToUpperInvariant(), 0, 0, [], ""),
    ("null key", null!, 0, 0, [], ""),
    ("negative timestamp", pk, -1, 0, [], ""),
    ("inexact timestamp", pk, 9007199254740992, 0, [], ""),
    ("negative kind", pk, 0, -1, [], ""),
    ("kind too large", pk, 0, 65536, [], ""),
    ("null tags", pk, 0, 0, null!, ""),
    ("empty tag", pk, 0, 0, [[]], ""),
    ("null tag", pk, 0, 0, [null!], ""),
    ("null tag value", pk, 0, 0, [["t", null!]], ""),
    ("invalid tag scalar", pk, 0, 0, [["t", "\udc00"]], ""),
    ("null content", pk, 0, 0, [], null!),
    ("invalid content scalar", pk, 0, 0, [], "\ud800"),
};
foreach (var c in malformed)
{
    RejectsMalformed(() => Nip01EventVerifier.Preimage(c.Key, c.Time, c.Kind, c.Tags, c.Content), c.Label + " preimage");
    RejectsMalformed(() => Nip01EventVerifier.ComputeEventId(c.Key, c.Time, c.Kind, c.Tags, c.Content), c.Label + " hash");
}
var quoted = new StringBuilder();
Nip01Json.AppendString(quoted, "\n\"\\\r\t\b\f");
Check(quoted.ToString() == "\"\\n\\\"\\\\\\r\\t\\b\\f\"", "NIP-01's seven short escapes");
Console.WriteLine(JsonSerializer.Serialize(new { bip340HashVectors = bip.RootElement.GetArrayLength(),
    independentlySignedNostrEvents = events.RootElement.GetArrayLength(), directMalformedInputs = malformed.Length,
    checkedStructureAndMutations = true }));
