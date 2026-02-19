# ── Stage 1: Build ──────────────────────────────────────────────────────────
FROM mcr.microsoft.com/dotnet/sdk:8.0 AS build
WORKDIR /src

# Restore dependencies first (layer caching)
COPY VulnShop/VulnShop.csproj VulnShop/
RUN dotnet restore VulnShop/VulnShop.csproj

# Copy and publish
COPY VulnShop/ VulnShop/
RUN dotnet publish VulnShop/VulnShop.csproj -c Release -o /app/publish --no-restore

# ── Stage 2: Runtime ─────────────────────────────────────────────────────────
FROM mcr.microsoft.com/dotnet/aspnet:8.0 AS runtime
WORKDIR /app

# Security awareness: run as non-root user
RUN groupadd --system appgroup && useradd --system --gid appgroup appuser

COPY --from=build /app/publish .

# Give ownership to appuser
RUN chown -R appuser:appgroup /app

USER appuser

EXPOSE 8080

# NOTE: The app uses ASPNETCORE_URLS env var (set in docker-compose)
ENTRYPOINT ["dotnet", "VulnShop.dll"]
