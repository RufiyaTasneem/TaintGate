
"""
TaintGate - MCP Tool Registry Cache

Caches tool definitions retrieved from MCP servers.
Supports:
- TTL-based expiration
- Per-server tool registries
- Cache invalidation
- Async-safe access
- Lazy cache refresh
"""

import asyncio
import copy
import time
from dataclasses import dataclass
from typing import Any, Awaitable, Callable


@dataclass
class CacheEntry:
    tools: list[Any]
    created_at: float


class ToolRegistryCache:
    def __init__(self, ttl: int = 300):
        """
        Args:
            ttl: Cache lifetime in seconds.
        """
        if ttl <= 0:
            raise ValueError("TTL must be greater than zero.")

        self.ttl = ttl
        self._cache: dict[str, CacheEntry] = {}
        self._locks: dict[str, asyncio.Lock] = {}
        self._lock = asyncio.Lock()

    async def _get_lock(self, server_name: str) -> asyncio.Lock:
        """Get or create a lock for an MCP server."""
        async with self._lock:
            if server_name not in self._locks:
                self._locks[server_name] = asyncio.Lock()

            return self._locks[server_name]

    def _is_valid(self, entry: CacheEntry) -> bool:
        """Check whether a cache entry has expired."""
        return time.monotonic() - entry.created_at < self.ttl

    async def get(self, server_name: str) -> list[Any] | None:
        """Retrieve cached tools if available and not expired."""
        entry = self._cache.get(server_name)

        if entry is None or not self._is_valid(entry):
            return None

        return copy.deepcopy(entry.tools)

    async def set(
        self,
        server_name: str,
        tools: list[Any],
    ) -> None:
        """Store tools for an MCP server."""
        if not server_name:
            raise ValueError("Server name cannot be empty.")

        if not isinstance(tools, list):
            raise TypeError("Tools must be provided as a list.")

        self._cache[server_name] = CacheEntry(
            tools=copy.deepcopy(tools),
            created_at=time.monotonic(),
        )

    async def get_or_load(
        self,
        server_name: str,
        loader: Callable[[], Awaitable[list[Any]]],
    ) -> list[Any]:
        """
        Return cached tools or fetch them using the loader.

        Concurrent requests for the same server share one refresh.
        """
        cached = await self.get(server_name)

        if cached is not None:
            return cached

        server_lock = await self._get_lock(server_name)

        async with server_lock:
            # Another request may have refreshed the cache.
            cached = await self.get(server_name)

            if cached is not None:
                return cached

            tools = await loader()

            if not isinstance(tools, list):
                raise TypeError("Tool loader must return a list.")

            await self.set(server_name, tools)

            return copy.deepcopy(tools)

    async def invalidate(self, server_name: str) -> bool:
        """Invalidate the cache for a particular MCP server."""
        return self._cache.pop(server_name, None) is not None

    async def clear(self) -> None:
        """Clear all cached tool registries."""
        self._cache.clear()

    async def get_cache_info(self) -> dict[str, dict[str, Any]]:
        """Return cache metadata without exposing tool contents."""
        current_time = time.monotonic()

        return {
            server_name: {
                "tool_count": len(entry.tools),
                "age_seconds": round(
                    current_time - entry.created_at, 2
                ),
                "valid": self._is_valid(entry),
            }
            for server_name, entry in self._cache.items()
        }


# Shared cache instance for the gateway.
tool_registry_cache = ToolRegistryCache(ttl=300)
