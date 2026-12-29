---
description: High-assurance C# and .NET standards covering /warnaserror, Roslyn analyzers, nullable safety, async/CancellationToken discipline, Span/ArrayPool hygiene, and NetArchTest/Stryker.NET.
---

# C# / .NET Assurance Standards

## Deterministic Gates (Run Before Semantic Audit)
- **Compiler & Roslyn Analyzers:** Enforce `<TreatWarningsAsErrors>true</TreatWarningsAsErrors>`, `<AnalysisLevel>latest-recommended</AnalysisLevel>`, and `dotnet build /warnaserror` centrally in `Directory.Build.props`.
- **Formatting & Tests:** Run `dotnet format --verify-no-changes` and `dotnet test` (iterate with `dotnet test --filter "FullyQualifiedName~<TestName>"` before full solution builds).
- **Supply Chain:** Run `dotnet list package --vulnerable --include-transitive` and pin transitive/direct versions consistently (prefer Central Package Management via `Directory.Packages.props`).

## C# / .NET Kill-List (Forbid in Production Paths)
- **Null-forgiving abuse:** Enable `<Nullable>enable</Nullable>` across all projects and forbid `!` null-forgiving operators on unvalidated inputs, DTOs, or DI lookups; validate boundaries explicitly (`ArgumentNullException.ThrowIfNull`).
- **Sync-over-async & broken async signatures:** Never call `.Result`, `.Wait()`, or `.GetAwaiter().GetResult()` on tasks (deadlock and thread-pool starvation risk); forbid `async void` outside framework event handlers; propagate `CancellationToken` through every async boundary.
- **Resource & socket leaks:** Wrap every `IDisposable` and `IAsyncDisposable` (streams, DB connections, `HttpResponseMessage`, `CancellationTokenSource`) in `using` / `await using`; never construct raw `new HttpClient()` per request (use `IHttpClientFactory`).
- **Unparameterized SQL:** Use parameterized EF Core LINQ (`FromSql` with `FormattableString`, never `FromSqlRaw` with interpolated strings) or parameterized Dapper commands; never concatenate external input into SQL.
- **Unsafe buffer pooling:** Always return `ArrayPool<T>.Shared` rentals inside `finally` (`clearArray: true` for sensitive data) and never read/write after `Return`; use `Span<T>`/`ReadOnlySpan<T>`/`ReadOnlyMemory<T>` for zero-alloc parsing on measured hot paths.
- **Captive DI lifetimes & ASP.NET Core / WinUI 3 platform traps:** Enable `ValidateScopes = true` and `ValidateOnBuild = true` so `Singleton` services never capture `Scoped` dependencies (`DbContext`). In ASP.NET Core, enforce canonical middleware ordering (`UseForwardedHeaders -> UseRouting -> UseCors -> UseAuthentication -> UseRateLimiter -> UseAuthorization`) and persist encrypted `DataProtection` key rings across container/replica restarts. In WinUI 3 / Windows App SDK, guard MSIX-only APIs (`Package.Current`, `ApplicationData.Current`) for unpackaged deployments, marshal UI updates via `DispatcherQueue`, and perform HWND interop exclusively through `WinRT.Interop.WindowNative.GetWindowHandle` / `Win32Interop.GetWindowIdFromWindow` / `AppWindow.GetFromWindowId`.

## Verification, Fitness Functions & Efficiency
- **Architectural Fitness Functions:** Enforce layering, forbidden namespace dependencies, and immutability/sealing rules automatically using `NetArchTest.Rules` (or `ArchUnitNET`) in the test suite.
- **Mutation & Benchmark Verification:** Harden critical domain logic with `Stryker.NET` (`dotnet stryker`), and validate allocation or throughput claims using `BenchmarkDotNet` (`[MemoryDiagnoser]`) before optimizing.
- **Zero-Reflection Hot Paths:** Prefer `[LoggerMessage]` source-generated logging and `System.Text.Json` source generators (`JsonSerializerContext`) on latency-sensitive or NativeAOT services.
