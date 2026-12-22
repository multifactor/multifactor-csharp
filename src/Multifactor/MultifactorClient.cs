using System.Text.Json;
using System.Text.Json.Serialization;

namespace Multifactor;

/// <summary>
/// The SDK's one client. It has every call of the API (<see cref="MultifactorBase"/>, made from the
/// document), and makes by itself what only the API key's kept half can: a portal's two halves, and a
/// session's link, keyed code, and start token. An app never needs the command to do any of it.
/// <c>new MultifactorClient()</c> reads MULTIFACTOR_API_KEY, and calls
/// https://api.multifactor.com/v1 or MULTIFACTOR_API_URL.
/// </summary>
public class MultifactorClient : MultifactorBase
{
    /// <summary>Portals, made with their halves by the SDK.</summary>
    public new PortalsWithHalves Portals { get; }

    /// <summary>Sessions, started by the SDK alone.</summary>
    public new SessionsStartedBySdk Sessions { get; }

    public MultifactorClient(ClientOptions? options = null) : base(new ApiClient(options))
    {
        var secrets = new AppSecrets(Api, Accounts);
        Portals = new PortalsWithHalves(Api, secrets);
        Sessions = new SessionsStartedBySdk(Api, secrets, Accounts);
    }

    public MultifactorClient(string apiKey) : this(new ClientOptions { ApiKey = apiKey }) { }

    internal static Envelope EnvelopeOf(Locked locked) => new(locked.M, locked.Iv, locked.Ct);

    internal static T Copy<T>(T value) => JsonSerializer.Deserialize<T>(JsonSerializer.Serialize(value, ApiClient.Json), ApiClient.Json)!;

    internal static bool SecretReplaced(MultifactorException error) => error.Code == "secret_replaced";
}

/// <summary>The app's secret, opened with the key's kept half and kept in memory only.</summary>
internal sealed class AppSecrets(ApiClient api, AccountsResource accounts)
{
    private readonly SemaphoreSlim _lock = new(1, 1);
    private readonly Dictionary<long, byte[]> _opened = new();
    private SecretLocks? _locks;

    public void Forget()
    {
        _locks = null;
        _opened.Clear();
    }

    public async Task<SecretLocks> ReadAsync(bool again, CancellationToken cancellationToken)
    {
        if (_locks is null || again)
        {
            _locks = await accounts.SecretLocksAsync(cancellationToken).ConfigureAwait(false);
        }
        return _locks;
    }

    public async Task<byte[]> VersionAsync(long version, CancellationToken cancellationToken)
    {
        await _lock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (_opened.TryGetValue(version, out var opened))
            {
                return opened;
            }
            var kept = api.Key.Kept ?? throw new InvalidOperationException(
                "This call needs the whole API key, with its kept half: the SDK uses that half to open the app's secret, and never sends it.");
            var locks = await ReadAsync(false, cancellationToken).ConfigureAwait(false);
            var entry = locks.Locks.FirstOrDefault(lockOf => lockOf.Version == version);
            if (entry is null)
            {
                // A version made since the locks were read: read them once more.
                locks = await ReadAsync(true, cancellationToken).ConfigureAwait(false);
                entry = locks.Locks.FirstOrDefault(lockOf => lockOf.Version == version);
            }
            if (entry is null)
            {
                throw new CryptoException("malformed", $"This key holds no lock for version {version} of the app's secret.");
            }
            var secret = Crypto.OpenAppSecret(locks.App, locks.Key, kept, MultifactorClient.EnvelopeOf(entry.Lock));
            _opened[version] = secret;
            return secret;
        }
        finally
        {
            _lock.Release();
        }
    }
}

/// <summary>A portal, and the page's half for the developer's page to hand the window. A phone portal has none.</summary>
public class CreatedPortal : Portal
{
    [JsonPropertyName("page_half")]
    public string? PageHalf { get; set; }
}

/// <summary>The portal calls; <c>CreateAsync</c> makes a portal with its halves.</summary>
public sealed class PortalsWithHalves : PortalsResource
{
    private readonly AppSecrets _secrets;

    internal PortalsWithHalves(ApiClient api, AppSecrets secrets) : base(api)
    {
        _secrets = secrets;
    }

    /// <summary>
    /// Make a portal: the SDK picks its n, derives its two halves from the app's current secret, and
    /// sends our API its half (both, for a phone portal). It fills N, ApiHalf, PageHalf and
    /// SecretVersion itself.
    /// </summary>
    public new async Task<CreatedPortal> CreateAsync(CreatePortal body, RequestOptions? options = null, CancellationToken cancellationToken = default)
    {
        var phone = body.Form == "phone";
        for (var attempt = 0; ; attempt++)
        {
            var locks = await _secrets.ReadAsync(false, cancellationToken).ConfigureAwait(false);
            var secret = await _secrets.VersionAsync(locks.SecretVersion, cancellationToken).ConfigureAwait(false);
            var n = Crypto.NewPortalSalt();
            var halves = Crypto.PortalHalves(secret, n);
            var sent = MultifactorClient.Copy(body);
            sent.N = n;
            sent.ApiHalf = halves.ApiHalf;
            sent.PageHalf = phone ? halves.PageHalf : null;
            sent.SecretVersion = locks.SecretVersion;
            try
            {
                // A new body is a new call: it carries a retry key of its own.
                var portal = await base.CreateAsync(sent, attempt == 0 ? options : null, cancellationToken).ConfigureAwait(false);
                var created = JsonSerializer.Deserialize<CreatedPortal>(JsonSerializer.Serialize(portal, ApiClient.Json), ApiClient.Json)!;
                created.PageHalf = phone ? null : halves.PageHalf;
                return created;
            }
            catch (MultifactorException error) when (attempt == 0 && MultifactorClient.SecretReplaced(error))
            {
                _secrets.Forget();
            }
        }
    }
}

/// <summary>The session calls; <c>StartAsync</c> starts a session by itself.</summary>
public sealed class SessionsStartedBySdk : SessionsResource
{
    private readonly AppSecrets _secrets;
    private readonly AccountsResource _accounts;

    internal SessionsStartedBySdk(ApiClient api, AppSecrets secrets, AccountsResource accounts) : base(api)
    {
        _secrets = secrets;
        _accounts = accounts;
    }

    /// <summary>
    /// Start a session on a connected account: one visit, by one browser. The SDK opens
    /// the share with the halves of its own version of the app's secret, makes the session's link and
    /// key itself (our API never sees the key), proves the start with the share's keyed
    /// code, and sends the start token of the app's current secret.
    /// </summary>
    public new async Task<StartedSession> StartAsync(StartSession body, RequestOptions? options = null, CancellationToken cancellationToken = default)
    {
        var account = await _accounts.GetAsync(body.Account, cancellationToken).ConfigureAwait(false);
        var halves = Crypto.PortalHalves(await _secrets.VersionAsync(account.SecretVersion, cancellationToken).ConfigureAwait(false), account.N);
        var shareKey = Crypto.OpenShareKey(halves, MultifactorClient.EnvelopeOf(account.ShareKey));
        var codeKey = Crypto.SessionCodeKey(halves);
        var mode = body.Mode ?? "browser";
        for (var attempt = 0; ; attempt++)
        {
            var link = Crypto.NewSessionLink(shareKey);
            var start = new StartLink(link.Id, link.Verifier, link.Wrapped);
            var code = Crypto.SessionCode(codeKey, account.Id, start, mode);
            var locks = await _secrets.ReadAsync(false, cancellationToken).ConfigureAwait(false);
            var secret = await _secrets.VersionAsync(locks.SecretVersion, cancellationToken).ConfigureAwait(false);
            var sent = MultifactorClient.Copy(body);
            sent.Mode = mode;
            sent.Link = new StartSessionLink
            {
                Id = start.Id,
                Verifier = start.Verifier,
                Wrapped = new Locked { M = start.Wrapped.M!, Iv = start.Wrapped.Iv!, Ct = start.Wrapped.Ct! },
            };
            sent.Code = new KeyedCode { At = code.At, Nonce = code.Nonce, Mac = code.Mac };
            sent.SecretVersion = locks.SecretVersion;
            sent.StartToken = Crypto.StartToken(secret, locks.App);
            try
            {
                var session = await base.StartAsync(sent, attempt == 0 ? options : null, cancellationToken).ConfigureAwait(false);
                return StartedSession.Of(session, link.Key, this);
            }
            catch (MultifactorException error) when (attempt == 0 && MultifactorClient.SecretReplaced(error))
            {
                _secrets.Forget();
            }
        }
    }
}
