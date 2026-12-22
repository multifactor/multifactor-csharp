using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Xunit;

namespace Multifactor.Tests;

/// <summary>Every case of the shared file, read from that file (never copied), through the SDK's own cryptography.</summary>
public class SharedCasesTests
{
    private static readonly string Root = FindRoot();

    private static string FindRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "VERSION")))
        {
            dir = dir.Parent;
        }
        return dir?.FullName ?? throw new InvalidOperationException("sdks/ not found");
    }

    internal static string Sdks => Root;

    private static JsonObject Cases() =>
        JsonNode.Parse(File.ReadAllText(Path.Combine(Root, "..", "packages", "shared", "lib", "crypto", "platform", "cases.json")))!["cases"]!.AsObject();

    public static IEnumerable<object[]> Every() =>
        Cases().SelectMany(group => group.Value!.AsArray().Select((c, index) => new object[] { $"{group.Key}: {c!["name"]}", group.Key, index }));

    private static readonly string[] Groups = { "api_key", "authorization", "app_secret", "portal", "parallax_link", "session_link", "session_code", "start_token", "envelope", "confirm", "webhook", "encoding" };

    [Fact]
    public void EveryGroupHasACheck() => Assert.Equal(Groups.OrderBy(g => g), Cases().Select(g => g.Key).OrderBy(g => g));

    private static string S(JsonNode? node) => node is JsonValue value && value.TryGetValue(out string? text) ? text : node?.ToJsonString() ?? "";

    private static byte[] Raw(JsonNode? node) => Crypto.FromBase64Url(S(node));

    private static Envelope Env(JsonNode? node) => new(node?["m"]?.GetValue<string>(), node?["iv"]?.GetValue<string>(), node?["ct"]?.GetValue<string>());

    private static JsonNode EnvJson(Envelope envelope) => new JsonObject { ["m"] = envelope.M, ["iv"] = envelope.Iv, ["ct"] = envelope.Ct };

    private static StartLink Link(JsonNode node) => new(S(node["id"]), S(node["verifier"]), Env(node["wrapped"]));

    private static JsonNode Outcome(Func<object> step)
    {
        try
        {
            return new JsonObject { ["result"] = JsonSerializer.SerializeToNode(step()) };
        }
        catch (CryptoException error)
        {
            return new JsonObject { ["error"] = error.Code };
        }
    }

    private static JsonNode Expected(JsonNode c) =>
        c["error"] is not null ? new JsonObject { ["error"] = c["error"]!.DeepClone() } : new JsonObject { ["result"] = c["result"]?.DeepClone() };

    private static void Same(string what, object? got, object? want)
    {
        var g = got is JsonNode gn ? gn : JsonSerializer.SerializeToNode(got);
        var w = want is JsonNode wn ? wn : JsonSerializer.SerializeToNode(want);
        Assert.True(JsonNode.DeepEquals(g, w), $"{what}: got {g?.ToJsonString()}, want {w?.ToJsonString()}");
    }

    [Theory]
    [MemberData(nameof(Every))]
    public void SharedCase(string name, string group, int index)
    {
        var c = Cases()[group]![index]!;
        var i = c["input"]!;
        var st = c["steps"];
        var r = c["result"];
        _ = name;
        switch (group)
        {
            case "api_key":
            {
                var key = Crypto.FormatApiKey(S(i["key_id"]), S(i["sent_half"]), S(i["kept_half"]));
                var parsed = ApiKey.Parse(key);
                Same("key", key, st!["key"]);
                Same("length", key.Length, st!["length"]);
                Same("sent part", parsed.Sent, st!["sent_part"]);
                Same("authorization", $"Bearer {parsed.Sent}", st!["authorization"]);
                Same("fingerprint", Crypto.Fingerprint(S(i["sent_half"])), r!["sent_half_fingerprint"]);
                break;
            }
            case "authorization":
            {
                var credential = Crypto.ReadCredential(S(i["header"]));
                var got = credential is null
                    ? new JsonObject { ["error"] = "unauthorized" }
                    : credential.Whole
                        ? new JsonObject { ["error"] = "key_sent_whole", ["result"] = new JsonObject { ["key_id"] = credential.KeyId } }
                        : new JsonObject { ["result"] = new JsonObject { ["key_id"] = credential.KeyId, ["sent_half"] = credential.Sent } };
                var want = Expected(c).AsObject();
                if (c["error"] is not null && r is not null)
                {
                    want["result"] = r.DeepClone();
                }
                Same("credential", got, want);
                break;
            }
            case "app_secret" when index == 0:
            {
                var locked = Crypto.LockAppSecret(S(i["app_id"]), S(i["key_id"]), S(i["kept_half"]), Raw(i["secret"]), Raw(i["iv"]));
                Same("lock", EnvJson(locked), r!["lock"]);
                Same("lock key", Crypto.ToBase64Url(Crypto.AppSecretLockKey(S(i["kept_half"]), S(i["key_id"]))), st!["lock_key"]);
                Same("associated data", Encoding.UTF8.GetString(Crypto.AppSecretAd(S(i["app_id"]), S(i["key_id"]))), st!["associated_data"]);
                Same("opened", Crypto.ToBase64Url(Crypto.OpenAppSecret(S(i["app_id"]), S(i["key_id"]), S(i["kept_half"]), Env(r!["lock"]))), r!["opened"]);
                break;
            }
            case "app_secret":
            case "envelope":
                Same("open", Outcome(() => Crypto.ToBase64Url(Crypto.OpenAppSecret(S(i["app_id"]), S(i["key_id"]), S(i["kept_half"]), Env(i["lock"])))), Expected(c));
                break;
            case "portal" when index == 0:
            {
                var halves = Crypto.PortalHalves(Raw(i["secret"]), S(i["n"]));
                Same("halves", new[] { halves.PageHalf, halves.ApiHalf }, new[] { S(st!["page_half"]), S(st!["api_half"]) });
                var shareKey = Crypto.GrantWrapKey(S(i["grant_key"]), S(i["grant_link_id"]));
                Same("share key", Crypto.ToBase64Url(shareKey), st!["share_key"]);
                Same("share lock key", Crypto.ToBase64Url(Crypto.ShareLockKey(halves)), st!["share_lock_key"]);
                Same("session code key", Crypto.ToBase64Url(Crypto.SessionCodeKey(halves)), st!["session_code_key"]);
                Same("share lock", EnvJson(Crypto.LockShareKey(halves, shareKey, Raw(i["iv"]))), r!["share_lock"]);
                Same("opened", Crypto.ToBase64Url(Crypto.OpenShareKey(halves, Env(r!["share_lock"]))), r!["opened"]);
                break;
            }
            case "portal":
            {
                var halves = i["secret"] is not null ? Crypto.PortalHalves(Raw(i["secret"]), S(i["n"])) : new Halves(S(i["page_half"]), S(i["api_half"]));
                Same("open", Outcome(() => Crypto.ToBase64Url(Crypto.OpenShareKey(halves, Env(i["share_lock"])))), Expected(c));
                break;
            }
            case "parallax_link":
            {
                var key = Crypto.FromHex(S(i["key"]));
                var (wrap, auth) = Crypto.ParallaxLinkKeys(key, S(i["link_id"]));
                Same("salt", st!["salt"], $"parallax-session-sync/v1:link-salt:{S(i["link_id"])}");
                Same("wrap", Crypto.ToBase64Url(wrap), st!["wrap"]);
                Same("auth", Crypto.ToBase64Url(auth), st!["auth"]);
                Same("verifier", Crypto.ParallaxVerifier(key, S(i["link_id"])), r!["verifier"]);
                break;
            }
            case "session_link" when index == 0:
            {
                var key = Crypto.FromHex(S(i["key"]));
                var made = Crypto.NewSessionLink(Raw(i["share_key"]), S(i["link_id"]), key, Raw(i["iv"]));
                Same("link", new JsonObject { ["id"] = made.Id, ["key"] = made.Key, ["verifier"] = made.Verifier, ["wrapped"] = EnvJson(made.Wrapped) }, r);
                var (wrap, auth) = Crypto.ParallaxLinkKeys(key, S(i["link_id"]));
                Same("link wrap", Crypto.ToBase64Url(wrap), st!["link_wrap"]);
                Same("link auth", Crypto.ToBase64Url(auth), st!["link_auth"]);
                Same("associated data", Encoding.UTF8.GetString(Crypto.SessionWrapAd(S(i["link_id"]))), st!["associated_data"]);
                Same("opened", Crypto.ToBase64Url(Crypto.OpenSessionLink(made.Id, made.Key, made.Wrapped)), i["share_key"]);
                break;
            }
            case "session_link":
                Same("open", Outcome(() => Crypto.ToBase64Url(Crypto.OpenSessionLink(S(i["link_id"]), S(i["key"]), Env(i["wrapped"])))), Expected(c));
                break;
            case "session_code":
            {
                var codeKey = Raw(i["code_key"]);
                var start = Link(i["link"]!);
                var (mode, account, at, nonce) = (S(i["mode"]), S(i["account"]), i["at"]!.GetValue<long>(), S(i["nonce"]));
                if (index == 0)
                {
                    Same("body text", Crypto.StartBodyText(start, mode), st!["body_text"]);
                    Same("body hash", Crypto.StartBodyHash(start, mode), st!["body_hash"]);
                    Same("message", Crypto.SessionCodeMessage(account, start, mode, at, nonce), st!["message"]);
                    var code = Crypto.SessionCode(codeKey, account, start, mode, at, nonce);
                    Same("code", new JsonObject { ["at"] = code.At, ["nonce"] = code.Nonce, ["mac"] = code.Mac }, r);
                    Same("checks", Crypto.CheckSessionCode(codeKey, account, start, mode, code), true);
                }
                else
                {
                    var passes = Crypto.CheckSessionCode(codeKey, account, start, mode, new KeyedCodeValue(at, nonce, S(i["mac"])));
                    Same("check", passes ? new JsonObject { ["result"] = true } : new JsonObject { ["error"] = "mismatch" }, new JsonObject { ["error"] = c["error"]!.DeepClone() });
                }
                break;
            }
            case "start_token":
            {
                if (i["current_version"] is null && c["error"] is null)
                {
                    var token = Crypto.StartToken(Raw(i["secret"]), S(i["app_id"]));
                    Same("token", token, r!["start_token"]);
                    Same("fingerprint", Crypto.Fingerprint(token), r!["fingerprint"]);
                }
                else
                {
                    var token = i["start_token"] is not null ? S(i["start_token"]) : Crypto.StartToken(Raw(i["secret"]), S(i["app_id"]));
                    Same("check", Outcome(() =>
                    {
                        Crypto.CheckStartToken(i["current_version"]?.GetValue<long>() ?? 2, S(i["current_fingerprint"]), i["secret_version"]?.GetValue<long>() ?? 2, token);
                        return new { accepted = true };
                    }), Expected(c));
                }
                break;
            }
            case "confirm":
            {
                var value = S(i["app_value"] ?? i["receipt"]);
                var print = i["app_value_fingerprint"] ?? i["receipt_fingerprint"];
                if (print is not null)
                {
                    var got = Crypto.MatchesFingerprint(value, S(print)) ? new JsonObject { ["result"] = new JsonObject { ["confirmed"] = true } } : new JsonObject { ["error"] = "mismatch" };
                    Same("confirm", got, Expected(c));
                }
                else if (c["error"] is not null)
                {
                    Same("fingerprint", Outcome(() => Crypto.Fingerprint(value)), Expected(c));
                }
                else
                {
                    Same("fingerprint", Outcome(() => Crypto.Fingerprint(value)), new JsonObject { ["result"] = (r!["app_value_fingerprint"] ?? r!["receipt_fingerprint"])!.DeepClone() });
                }
                break;
            }
            case "webhook":
            {
                var timestamp = S(i["timestamp"]);
                if (i["secret"] is not null)
                {
                    Same("signed", st!["signed"], $"{S(i["id"])}.{timestamp}.{S(i["body"])}");
                    Same("signature", Crypto.SignWebhook(S(i["secret"]), S(i["id"]), timestamp, S(i["body"])), r!["signature"]);
                }
                else
                {
                    var secrets = i["secrets"]!.AsArray().Select(S).ToList();
                    Same("verify", Outcome(() =>
                    {
                        Crypto.VerifyWebhook(secrets, S(i["id"]), timestamp, S(i["signature"]), S(i["body"]), i["now"]!.GetValue<long>());
                        return new { verified = true };
                    }), Expected(c));
                }
                break;
            }
            case "encoding":
                Same("decode", Outcome(() => Crypto.ToHex(Crypto.FromBase64Url(S(i["text"])))), Expected(c));
                break;
            default:
                Assert.Fail($"the SDK has no check for the group {group}");
                break;
        }
    }
}
