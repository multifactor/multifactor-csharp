dotnet add package Multifactor

# Multifactor for .NET

People share their online accounts with your app through Multifactor, and your AI agent uses them in short sessions, without ever seeing a password. This package is the SDK for C# and .NET, `Multifactor` on NuGet.

It supports .NET 10: every version that .NET's makers still support. Its cryptography is `System.Security.Cryptography`.

## Your key

The SDK reads your app's API key from `MULTIFACTOR_API_KEY`, or takes it as `new MultifactorClient(apiKey)`. It sends only the key's first half; the second half stays on your server.

## Ask someone to share an account

```csharp
using Multifactor;

var multifactor = new MultifactorClient();

// On your server: a portal for one person, and the half your page hands the window.
var portal = await multifactor.Portals.CreateAsync(new CreatePortal { Services = ["amazon.com"], Access = "full" });
Console.WriteLine($"{portal.Id} {portal.PageHalf}");
```

## Start a session

```csharp
var session = await multifactor.Sessions.StartAsync(new StartSession { Account = "acc_Q3mZ8vT1sB6n" });

using var playwright = await Microsoft.Playwright.Playwright.CreateAsync();
var browser = await playwright.Chromium.LaunchAsync();
// Sets the session's cookie and opens its address. Closing the browser ends the session.
await session.AttachAsync(await browser.NewPageAsync());
```

Any other browser tool uses the session's own values: `session.Cookie` (set it before the first page load), `session.Header` (for a tool that keeps no cookies), or `session.Address` and `session.Key` (for a tool that can only open an address and type). A session is one visit, by one browser. If someone else opened it first, the SDK ends it and throws `SessionClaimedException` with their IP address and browser. It lasts an hour unless you ask for longer, and 24 hours at most; `session.EndAsync()` ends it sooner. `AttachAsync` needs Playwright for .NET (`Microsoft.Playwright`) in your project.

## Every call

Every call of the API is an async method, by resource: `Services`, `Portals`, `Accounts`, `Sessions`, `WebhookEndpoints`, `WebhookDeliveries`, `Events`, and `Usage`. Long lists come a page at a time; `AllAsync` reads them all:

```csharp
var page = await multifactor.Accounts.ListAsync();
await foreach (var account in page.AllAsync())
{
    Console.WriteLine($"{account.Id} {account.Status}");
}
```

Every call that makes something carries a retry key; pass `new RequestOptions("...")` to choose it. Every error the API answers is a `MultifactorException` with its `Code`, its sentence, and its `DocsUrl`.

## Check a webhook

```csharp
var webhookEvent = Webhooks.Verify(body, headers, "whsec_...");
```

It refuses a delivery whose signature does not match, or that is more than five minutes old.

## More

The docs: https://multifactor.com/docs. The API's address is `https://api.multifactor.com/v1`; set `MULTIFACTOR_API_URL` to call another.

MIT licence.
