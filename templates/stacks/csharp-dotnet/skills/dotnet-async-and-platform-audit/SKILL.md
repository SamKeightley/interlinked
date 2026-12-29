---
name: dotnet-async-and-platform-audit
description: "Audits .NET async/CancellationToken flow, Span/pooling safety, DI lifetimes, and WinUI/ASP.NET boundaries. Use on C#/.NET diffs. Skip csproj bumps."
---

# Audit .NET Async Flow, Pooling, DI Lifetimes, and Platform Seams

Run a Quote-First async, memory-pooling, dependency-injection, and ASP.NET/WinUI boundary audit aligned with `.agents/rules/csharp-dotnet.md`.

## Ground Rules

- **Quote-First Reachability:** Cite exact `file:line` sites for every async signature, pooled/disposable handle, DI registration, middleware call, and WinUI interop boundary.
- **Warnings Are Errors:** All affected projects must compile cleanly under `<Nullable>enable</Nullable>` and `dotnet build /warnaserror`.
- **No Sync-Over-Async or Captive Scopes:** Thread-pool starvation and singleton-captured scoped dependencies fail review immediately.

## Steps

1. **Async & `CancellationToken` Flow:** Quote every async entry point and I/O call. Reject `async void` (except XAML UI event handlers wrapped in top-level `try/catch`), reject `.Result`, `.Wait()`, and `.GetAwaiter().GetResult()`, and propagate `CancellationToken` end-to-end.
2. **Nullability, Disposables & `ArrayPool<T>` Symmetry:** Reject unvalidated `!` null-forgiving operators and per-request `new HttpClient()` (require `IHttpClientFactory`). Scope `IDisposable`/`IAsyncDisposable` in `using`/`await using`, and return `ArrayPool<T>.Shared` buffers inside `finally` (`clearArray: true` on sensitive data) with zero post-return reads.
3. **DI Captive-Dependency Audit:** Verify `Singleton` registrations never inject `Scoped` services (`DbContext`, per-request handlers)—route via `IServiceScopeFactory` or `IDbContextFactory<T>` and keep `ValidateScopes = true` + `ValidateOnBuild = true` enabled.
4. **ASP.NET Core & WinUI 3 Platform Boundaries:** On ASP.NET Core, verify middleware order (`UseForwardedHeaders -> UseRouting -> UseCors -> UseAuthentication -> UseRateLimiter -> UseAuthorization`), parameterized EF/Dapper SQL, and persisted encrypted DataProtection key rings; on WinUI 3, guard packaged-only APIs (`Package.Current`, `ApplicationData.Current`) for unpackaged runs, marshal UI updates via `DispatcherQueue`, and use `WindowNative.GetWindowHandle` / `WindowId` for HWND interop.
5. **Mechanical Gates & Verdict:** Run `dotnet build /warnaserror`, `dotnet format --verify-no-changes`, and `dotnet test`. Report `PASS` or `BLOCKED` with quoted `file:line` evidence.
