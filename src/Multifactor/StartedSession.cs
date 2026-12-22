using System.Text.Json;
using System.Text.Json.Serialization;

namespace Multifactor;

/// <summary>The cookie a browser tool sets before it opens the address, on <c>Host</c> only.</summary>
public sealed record SessionCookie(string Name, string Value, string Host, string Path, bool Secure, bool HttpOnly, string SameSite);

/// <summary>Someone else opened the session first: the SDK ended it.</summary>
public sealed class SessionClaimedException(string sessionId, string ip, string browser)
    : Exception($"Session {sessionId} was already claimed by {browser} at {ip}, so the SDK ended it. Start a new session.")
{
    public string Ip { get; } = ip;
    public string Browser { get; } = browser;
}

/// <summary>
/// A started session: the session as the API answered it, and its key, which is not in
/// its JSON, so a log of the session holds no key. The cookie a browser tool sets before it opens the
/// address, the one header a tool that keeps no cookies sends, and the key a tool that can only open
/// an address and type types on the session's own key page. The address alone opens nothing.
/// With Playwright for .NET, <see cref="AttachAsync"/> does it in one line.
/// </summary>
public sealed class StartedSession : Session
{
    /// <summary>Parallax's key cookie: __Host-, so Secure, Path=/, and no Domain; HttpOnly; SameSite=Lax.</summary>
    public const string CookieName = "__Host-plx-session-sync-key";

    /// <summary>The header a tool that keeps no cookies sends.</summary>
    public const string HeaderName = "x-multifactor-session-key";

    private string _key = "";
    private SessionsResource? _sessions;

    internal static StartedSession Of(Session session, string key, SessionsResource sessions)
    {
        var started = JsonSerializer.Deserialize<StartedSession>(JsonSerializer.Serialize(session, ApiClient.Json), ApiClient.Json)!;
        started._key = key;
        started._sessions = sessions;
        return started;
    }

    /// <summary>The session's key, 64 hex: the cookie's value, the header's, and what a tool types. Our API never saw it.</summary>
    [JsonIgnore]
    public string Key => _key;

    /// <summary>The session's own host, from the address our API answered: never a fixed domain.</summary>
    [JsonIgnore]
    public string Host => new Uri(Address).Authority;

    [JsonIgnore]
    public SessionCookie Cookie => new(CookieName, _key, Host, "/", true, true, "Lax");

    /// <summary>The one header a tool that keeps no cookies sends. It opens only a session started with mode "header".</summary>
    [JsonIgnore]
    public KeyValuePair<string, string> Header => new(HeaderName, _key);

    /// <summary>End the session now (ended_by_app).</summary>
    public Task<Session> EndAsync(CancellationToken cancellationToken = default) => _sessions!.EndAsync(Id, null, cancellationToken);

    /// <summary>The session as the API has it now.</summary>
    public Task<Session> RefreshAsync(CancellationToken cancellationToken = default) => _sessions!.GetAsync(Id, cancellationToken);

    /// <summary>Ends the session and throws <see cref="SessionClaimedException"/> when the API says someone claimed it.</summary>
    public async Task EndIfClaimedAsync(CancellationToken cancellationToken = default)
    {
        var now = await RefreshAsync(cancellationToken).ConfigureAwait(false);
        if (now.ClaimedBy is { } claimed)
        {
            await EndQuietlyAsync().ConfigureAwait(false);
            throw new SessionClaimedException(Id, claimed.Ip, claimed.Browser);
        }
    }

    private async Task EndQuietlyAsync()
    {
        try
        {
            Status = (await EndAsync().ConfigureAwait(false)).Status;
        }
        catch (MultifactorException)
        {
            // The session may have ended already.
        }
    }

    /// <summary>
    /// Set the session's cookie on a Playwright page's browser, and open the address.
    /// Closing that browser ends the session. If someone else claimed the session
    /// first, the SDK ends it and throws <see cref="SessionClaimedException"/> with their IP address and
    /// browser.
    /// </summary>
    public async Task<Microsoft.Playwright.IResponse?> AttachAsync(Microsoft.Playwright.IPage page)
    {
        await EndIfClaimedAsync().ConfigureAwait(false);
        var context = page.Context;
        // By address, not domain: a __Host- cookie has no Domain.
        await context.AddCookiesAsync(new[]
        {
            new Microsoft.Playwright.Cookie
            {
                Name = CookieName,
                Value = _key,
                Url = $"https://{Host}/",
                Secure = true,
                HttpOnly = true,
                SameSite = Microsoft.Playwright.SameSiteAttribute.Lax,
            },
        }).ConfigureAwait(false);
        context.Close += (_, _) => EndQuietlyAsync().GetAwaiter().GetResult();
        var response = await page.GotoAsync(Address).ConfigureAwait(false);
        if (response is not null && response.Status is 401 or 403 or 409 or 410)
        {
            await EndIfClaimedAsync().ConfigureAwait(false);
        }
        return response;
    }
}

/// <summary>A delivery that is not ours, or not now: Code is too_old, mismatch, or malformed.</summary>
public sealed class WebhookVerificationException(string code, string message) : Exception(message)
{
    public string Code { get; } = code;
}

/// <summary>
/// Checking a webhook in one call: Standard Webhooks 1.0.0, the headers webhook-id,
/// webhook-timestamp and webhook-signature, and the endpoint's whsec_ secret. It refuses one that is
/// more than five minutes old.
/// </summary>
public static class Webhooks
{
    /// <summary>Check a delivery, and give its event. Secrets: the endpoint's, or both while a roll's old one signs.</summary>
    public static WebhookEvent Verify(string body, IEnumerable<KeyValuePair<string, string>> headers, params string[] secrets) =>
        Verify(body, headers, DateTimeOffset.UtcNow.ToUnixTimeSeconds(), secrets);

    /// <summary>Verify at a given time, in seconds since 1970.</summary>
    public static WebhookEvent Verify(string body, IEnumerable<KeyValuePair<string, string>> headers, long now, params string[] secrets)
    {
        var list = headers.ToList();
        string Header(string name) =>
            list.FirstOrDefault(pair => string.Equals(pair.Key, name, StringComparison.OrdinalIgnoreCase)).Value
            ?? throw new WebhookVerificationException("malformed", $"The delivery has no {name} header.");
        try
        {
            Crypto.VerifyWebhook(secrets, Header("webhook-id"), Header("webhook-timestamp"), Header("webhook-signature"), body, now);
        }
        catch (CryptoException error)
        {
            throw new WebhookVerificationException(error.Code, error.Message);
        }
        try
        {
            return JsonSerializer.Deserialize<WebhookEvent>(body, ApiClient.Json)!;
        }
        catch (JsonException)
        {
            throw new WebhookVerificationException("malformed", "The delivery's body is not an event.");
        }
    }
}
