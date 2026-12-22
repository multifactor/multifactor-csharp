using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace Multifactor;

/// <summary>Why a step refused: malformed, unknown_method, wrong_key, key_sent_whole, mismatch, secret_replaced or too_old.</summary>
public sealed class CryptoException : Exception
{
    public string Code { get; }

    internal CryptoException(string code, string message) : base(message)
    {
        Code = code;
    }
}

/// <summary>A locked value: the method, the IV, and the ciphertext followed by GCM's tag, base64url.</summary>
public sealed record Envelope(string? M, string? Iv, string? Ct);

/// <summary>A portal's two one-time halves, base64url: the page's and our API's.</summary>
public sealed record Halves(string PageHalf, string ApiHalf);

/// <summary>A session's link: its id, its key (64 hex, never sent to our API), the verifier, and the wrapped share key.</summary>
public sealed record SessionLink(string Id, string Key, string Verifier, Envelope Wrapped);

/// <summary>The link as a start sends it: everything but its key.</summary>
public sealed record StartLink(string Id, string Verifier, Envelope Wrapped);

/// <summary>The code that proves a start: when, a nonce, and the HMAC-SHA-384 of the message.</summary>
public sealed record KeyedCodeValue(long At, string Nonce, string Mac);

/// <summary>An Authorization header as our API reads it.</summary>
public sealed record Credential(bool Whole, string KeyId, string? Sent);

/// <summary>
/// The developer platform's cryptography, by hand: the same steps as the shared
/// module, which its shared cases pin and every SDK runs unchanged. Symmetric only, from
/// System.Security.Cryptography: AES-256-GCM, HKDF, HMAC-SHA-384 and SHA-384, with SHA-256 where an
/// older format fixes it (Parallax's link format, Standard Webhooks). No public-key code.
/// </summary>
public static class Crypto
{
    private const string PlatformV1 = "multifactor.platform.v1";
    private const string SessionCodeV1 = "multifactor.session.v1";
    private const string MethodAes256Gcm = "mf.v1.aes256gcm";
    private const int SecretBytes = 32;
    private const int CodeKeyBytes = 48;
    private const int IvBytes = 12;
    private const int TagBytes = 16;
    private const long WebhookToleranceSeconds = 5 * 60;
    private const string ParallaxDomain = "parallax-session-sync/v1";
    private const string Base32Lower = "abcdefghijklmnopqrstuvwxyz234567";
    private static readonly Regex Base64UrlText = new("^[A-Za-z0-9_-]*$");
    private static readonly Regex LowerHex = new("^(?:[0-9a-f]{2})*$");
    private static readonly Regex KeyId = new("^[a-z2-7]{12}$");
    private static readonly Regex Half = new("^[A-Za-z0-9_-]{43}$");
    private static readonly Regex LinkId = new("^[a-z2-7]{16}$");

    private static string Label(string name) => $"{PlatformV1} {name}";

    private static CryptoException Refuse(string code, string message) => new(code, message);

    private static byte[] Utf8(string text) => Encoding.UTF8.GetBytes(text);

    // ---------------------------------------------------------------- encoding

    public static string ToBase64Url(byte[] data) => Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    /// <summary>Strict: padding, +, /, white space, a length no encoding gives, or unused bits set are refused.</summary>
    public static byte[] FromBase64Url(string text)
    {
        if (text is null || !Base64UrlText.IsMatch(text) || text.Length % 4 == 1)
        {
            throw Refuse("malformed", "Not base64url.");
        }
        byte[] data;
        try
        {
            var padded = text.Replace('-', '+').Replace('_', '/') + new string('=', (4 - text.Length % 4) % 4);
            data = Convert.FromBase64String(padded);
        }
        catch (FormatException)
        {
            throw Refuse("malformed", "Not base64url.");
        }
        if (ToBase64Url(data) != text)
        {
            throw Refuse("malformed", "Not base64url.");
        }
        return data;
    }

    public static string ToHex(byte[] data) => Convert.ToHexStringLower(data);

    /// <summary>Lower-case hex only, as Parallax writes its keys.</summary>
    public static byte[] FromHex(string text)
    {
        if (!LowerHex.IsMatch(text))
        {
            throw Refuse("malformed", "Not lower-case hex.");
        }
        return Convert.FromHexString(text);
    }

    private static byte[] DecodeSecret(string text, int length)
    {
        var data = FromBase64Url(text);
        if (data.Length != length)
        {
            throw Refuse("malformed", $"Expected {length} bytes, got {data.Length}.");
        }
        return data;
    }

    /// <summary>Equal in time that depends only on the lengths.</summary>
    public static bool ConstantTimeEquals(string a, string b) =>
        CryptographicOperations.FixedTimeEquals(Utf8(a), Utf8(b));

    internal static string RandomBase32(int length) =>
        new(RandomNumberGenerator.GetBytes(length).Select(b => Base32Lower[b % 32]).ToArray());

    // ---------------------------------------------------------------- primitives

    private static byte[] HkdfSha384(byte[] ikm, byte[] salt, string info, int length) =>
        HKDF.DeriveKey(HashAlgorithmName.SHA384, ikm, length, salt, Utf8(info));

    private static byte[] HkdfSha256(byte[] ikm, byte[] salt, string info, int length) =>
        HKDF.DeriveKey(HashAlgorithmName.SHA256, ikm, length, salt, Utf8(info));

    /// <summary>base64url of the SHA-384 of a 32-byte value's bytes.</summary>
    public static string Fingerprint(string value) => ToBase64Url(SHA384.HashData(DecodeSecret(value, SecretBytes)));

    public static bool MatchesFingerprint(string value, string expected)
    {
        try
        {
            return ConstantTimeEquals(Fingerprint(value), expected);
        }
        catch (CryptoException)
        {
            return false;
        }
    }

    // ---------------------------------------------------------------- envelopes

    public static Envelope Lock(byte[] key, byte[] plaintext, byte[] ad, byte[]? iv = null)
    {
        var nonce = iv ?? RandomNumberGenerator.GetBytes(IvBytes);
        if (key.Length != SecretBytes || nonce.Length != IvBytes)
        {
            throw Refuse("malformed", "A 32-byte key, a 12-byte IV.");
        }
        var ct = new byte[plaintext.Length];
        var tag = new byte[TagBytes];
        using var aes = new AesGcm(key, TagBytes);
        aes.Encrypt(nonce, plaintext, ct, tag, ad);
        return new Envelope(MethodAes256Gcm, ToBase64Url(nonce), ToBase64Url([.. ct, .. tag]));
    }

    /// <summary>Opens a locked value, refusing an unknown method before anything else.</summary>
    public static byte[] Unlock(byte[] key, Envelope envelope, byte[] ad)
    {
        if (envelope?.M is null || envelope.Iv is null || envelope.Ct is null)
        {
            throw Refuse("malformed", "Not a locked value.");
        }
        if (envelope.M != MethodAes256Gcm)
        {
            throw Refuse("unknown_method", $"Unknown method \"{envelope.M}\".");
        }
        var iv = FromBase64Url(envelope.Iv);
        var ct = FromBase64Url(envelope.Ct);
        if (key.Length != SecretBytes || iv.Length != IvBytes || ct.Length < TagBytes)
        {
            throw Refuse("malformed", "Not a locked value.");
        }
        var plaintext = new byte[ct.Length - TagBytes];
        try
        {
            using var aes = new AesGcm(key, TagBytes);
            aes.Decrypt(iv, ct.AsSpan(0, plaintext.Length), ct.AsSpan(plaintext.Length), plaintext, ad);
        }
        catch (AuthenticationTagMismatchException)
        {
            throw Refuse("wrong_key", "The locked value did not open.");
        }
        return plaintext;
    }

    // ---------------------------------------------------------------- the API key

    public static string FormatApiKey(string keyId, string sent, string kept)
    {
        if (!KeyId.IsMatch(keyId) || !Half.IsMatch(sent) || !Half.IsMatch(kept))
        {
            throw Refuse("malformed", "Not an API key's parts.");
        }
        DecodeSecret(sent, SecretBytes);
        DecodeSecret(kept, SecretBytes);
        return $"mf_{keyId}.{sent}.{kept}";
    }

    /// <summary>Reads an Authorization header as our API does: null when it does not parse.</summary>
    public static Credential? ReadCredential(string? header)
    {
        if (header is null || !header.StartsWith("Bearer mf_", StringComparison.Ordinal))
        {
            return null;
        }
        var rest = header["Bearer mf_".Length..];
        if (rest.Any(char.IsWhiteSpace))
        {
            return null;
        }
        var parts = rest.Split('.');
        if (!KeyId.IsMatch(parts[0]))
        {
            return null;
        }
        if (parts.Length >= 3)
        {
            return new Credential(true, parts[0], null);
        }
        if (parts.Length != 2 || !Half.IsMatch(parts[1]))
        {
            return null;
        }
        try
        {
            DecodeSecret(parts[1], SecretBytes);
        }
        catch (CryptoException)
        {
            return null;
        }
        return new Credential(false, parts[0], parts[1]);
    }

    // ---------------------------------------------------------------- the app's secret

    public static byte[] AppSecretLockKey(string kept, string keyId) =>
        HkdfSha384(DecodeSecret(kept, SecretBytes), Utf8(keyId), Label("app-secret"), SecretBytes);

    public static byte[] AppSecretAd(string appId, string keyId) => Utf8($"{appId}\n{keyId}");

    public static Envelope LockAppSecret(string appId, string keyId, string kept, byte[] secret, byte[]? iv = null)
    {
        if (secret.Length != SecretBytes)
        {
            throw Refuse("malformed", "An app's secret is 32 bytes.");
        }
        return Lock(AppSecretLockKey(kept, keyId), secret, AppSecretAd(appId, keyId), iv);
    }

    public static byte[] OpenAppSecret(string appId, string keyId, string kept, Envelope locked)
    {
        var secret = Unlock(AppSecretLockKey(kept, keyId), locked, AppSecretAd(appId, keyId));
        return secret.Length == SecretBytes ? secret : throw Refuse("malformed", "An app's secret is 32 bytes.");
    }

    // ---------------------------------------------------------------- a portal's halves

    public static string NewPortalSalt() => ToBase64Url(RandomNumberGenerator.GetBytes(SecretBytes));

    public static Halves PortalHalves(byte[] secret, string n)
    {
        if (secret.Length != SecretBytes)
        {
            throw Refuse("malformed", "An app's secret is 32 bytes.");
        }
        var salt = DecodeSecret(n, SecretBytes);
        return new Halves(
            ToBase64Url(HkdfSha384(secret, salt, Label("page-half"), SecretBytes)),
            ToBase64Url(HkdfSha384(secret, salt, Label("api-half"), SecretBytes)));
    }

    private static byte[] Joined(Halves halves) =>
        [.. DecodeSecret(halves.PageHalf, SecretBytes), .. DecodeSecret(halves.ApiHalf, SecretBytes)];

    public static byte[] ShareLockKey(Halves halves) => HkdfSha384(Joined(halves), [], Label("share-lock"), SecretBytes);

    public static Envelope LockShareKey(Halves halves, byte[] shareKey, byte[]? iv = null) =>
        shareKey.Length == SecretBytes ? Lock(ShareLockKey(halves), shareKey, [], iv) : throw Refuse("malformed", "A share's key is 32 bytes.");

    public static byte[] OpenShareKey(Halves halves, Envelope locked)
    {
        var shareKey = Unlock(ShareLockKey(halves), locked, []);
        return shareKey.Length == SecretBytes ? shareKey : throw Refuse("malformed", "A share's key is 32 bytes.");
    }

    // ---------------------------------------------------------------- Parallax's link format

    /// <summary>Parallax's deriveLinkKeys: HKDF-SHA-256 into a wrap key and an auth key.</summary>
    public static (byte[] Wrap, byte[] Auth) ParallaxLinkKeys(byte[] key, string linkId)
    {
        if (key.Length != SecretBytes)
        {
            throw Refuse("malformed", "A link's key is 32 bytes.");
        }
        var salt = Utf8($"{ParallaxDomain}:link-salt:{linkId}");
        return (HkdfSha256(key, salt, $"{ParallaxDomain}:link-wrap", SecretBytes), HkdfSha256(key, salt, $"{ParallaxDomain}:link-auth", SecretBytes));
    }

    public static string ParallaxVerifier(byte[] key, string linkId) => ToHex(SHA256.HashData(ParallaxLinkKeys(key, linkId).Auth));

    public static byte[] GrantWrapKey(string grantKeyHex, string grantLinkId)
    {
        var key = FromHex(grantKeyHex);
        return key.Length == SecretBytes ? ParallaxLinkKeys(key, grantLinkId).Wrap : throw Refuse("malformed", "A link's key is 64 hex.");
    }

    public static byte[] SessionWrapAd(string linkId) => Utf8($"{ParallaxDomain}:wrapped-grant:{linkId}");

    public static SessionLink NewSessionLink(byte[] shareKey, string? linkId = null, byte[]? key = null, byte[]? iv = null)
    {
        if (shareKey.Length != SecretBytes)
        {
            throw Refuse("malformed", "A share's key is 32 bytes.");
        }
        var id = linkId ?? RandomBase32(16);
        if (!LinkId.IsMatch(id))
        {
            throw Refuse("malformed", "Not a link id.");
        }
        var linkKey = key ?? RandomNumberGenerator.GetBytes(SecretBytes);
        var wrapped = Lock(ParallaxLinkKeys(linkKey, id).Wrap, shareKey, SessionWrapAd(id), iv);
        return new SessionLink(id, ToHex(linkKey), ParallaxVerifier(linkKey, id), wrapped);
    }

    public static byte[] OpenSessionLink(string linkId, string keyHex, Envelope wrapped) =>
        Unlock(ParallaxLinkKeys(FromHex(keyHex), linkId).Wrap, wrapped, SessionWrapAd(linkId));

    // ---------------------------------------------------------------- the keyed code

    public static byte[] SessionCodeKey(Halves halves) => HkdfSha384(Joined(halves), [], Label("session-code"), CodeKeyBytes);

    public static string StartBodyText(StartLink link, string mode) =>
        string.Join("\n", link.Id, link.Verifier, link.Wrapped.M, link.Wrapped.Iv, link.Wrapped.Ct, mode);

    public static string StartBodyHash(StartLink link, string mode) => ToBase64Url(SHA384.HashData(Utf8(StartBodyText(link, mode))));

    public static string SessionCodeMessage(string account, StartLink link, string mode, long at, string nonce) =>
        at < 0
            ? throw Refuse("malformed", "A time in whole seconds.")
            : string.Join("\n", SessionCodeV1, account, link.Id, StartBodyHash(link, mode), at.ToString(System.Globalization.CultureInfo.InvariantCulture), nonce);

    public static KeyedCodeValue SessionCode(byte[] codeKey, string account, StartLink link, string mode, long? at = null, string? nonce = null)
    {
        var when = at ?? DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var once = nonce ?? ToBase64Url(RandomNumberGenerator.GetBytes(16));
        var message = SessionCodeMessage(account, link, mode, when, once);
        return new KeyedCodeValue(when, once, ToBase64Url(HMACSHA384.HashData(codeKey, Utf8(message))));
    }

    public static bool CheckSessionCode(byte[] codeKey, string account, StartLink link, string mode, KeyedCodeValue code)
    {
        try
        {
            return ConstantTimeEquals(SessionCode(codeKey, account, link, mode, code.At, code.Nonce).Mac, code.Mac);
        }
        catch (CryptoException)
        {
            return false;
        }
    }

    // ---------------------------------------------------------------- the start token

    public static string StartToken(byte[] secret, string appId) =>
        secret.Length == SecretBytes
            ? ToBase64Url(HkdfSha384(secret, Utf8(appId), Label("start-token"), SecretBytes))
            : throw Refuse("malformed", "An app's secret is 32 bytes.");

    public static void CheckStartToken(long currentVersion, string currentFingerprint, long secretVersion, string token)
    {
        if (secretVersion != currentVersion)
        {
            throw Refuse("secret_replaced", "This app's secret was replaced. Start sessions with the current secret.");
        }
        if (!MatchesFingerprint(token, currentFingerprint))
        {
            throw Refuse("mismatch", "The start token does not match.");
        }
    }

    // ---------------------------------------------------------------- Standard Webhooks

    private static byte[] WebhookKey(string secret)
    {
        if (!secret.StartsWith("whsec_", StringComparison.Ordinal))
        {
            throw Refuse("malformed", "A webhook secret starts whsec_.");
        }
        byte[] key;
        try
        {
            key = Convert.FromBase64String(secret["whsec_".Length..]);
        }
        catch (FormatException)
        {
            throw Refuse("malformed", "Not base64.");
        }
        return key.Length is >= 24 and <= 64 ? key : throw Refuse("malformed", "A webhook secret is 24 to 64 bytes.");
    }

    public static string SignWebhook(string secret, string id, string timestamp, string body) =>
        "v1," + Convert.ToBase64String(HMACSHA256.HashData(WebhookKey(secret), Utf8($"{id}.{timestamp}.{body}")));

    public static void VerifyWebhook(IEnumerable<string> secrets, string id, string timestamp, string signature, string body, long now)
    {
        if (!Regex.IsMatch(timestamp, "^[0-9]{1,18}$") || Math.Abs(now - long.Parse(timestamp, System.Globalization.CultureInfo.InvariantCulture)) > WebhookToleranceSeconds)
        {
            throw Refuse("too_old", "The webhook's timestamp is too old or too new.");
        }
        var offered = signature.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        foreach (var secret in secrets)
        {
            var expected = SignWebhook(secret, id, timestamp, body);
            if (offered.Any(candidate => ConstantTimeEquals(candidate, expected)))
            {
                return;
            }
        }
        throw Refuse("mismatch", "No webhook signature matched.");
    }
}
