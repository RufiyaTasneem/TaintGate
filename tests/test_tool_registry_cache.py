
import asyncio
import pytest

from tool_registry_cache import ToolRegistryCache


@pytest.mark.asyncio
async def test_cache_stores_and_retrieves_tools():
    cache = ToolRegistryCache(ttl=300)

    tools = [{"name": "read_document"}]

    await cache.set("mock_server", tools)

    result = await cache.get("mock_server")

    assert result == tools


@pytest.mark.asyncio
async def test_cache_returns_none_for_missing_server():
    cache = ToolRegistryCache()

    result = await cache.get("unknown_server")

    assert result is None


@pytest.mark.asyncio
async def test_cache_invalidation():
    cache = ToolRegistryCache()

    await cache.set("mock_server", [{"name": "read_document"}])

    invalidated = await cache.invalidate("mock_server")

    assert invalidated is True
    assert await cache.get("mock_server") is None


@pytest.mark.asyncio
async def test_cache_clear():
    cache = ToolRegistryCache()

    await cache.set("server1", [{"name": "tool1"}])
    await cache.set("server2", [{"name": "tool2"}])

    await cache.clear()

    assert await cache.get("server1") is None
    assert await cache.get("server2") is None


@pytest.mark.asyncio
async def test_get_or_load_fetches_tools():
    cache = ToolRegistryCache()
    calls = 0

    async def loader():
        nonlocal calls
        calls += 1
        return [{"name": "read_document"}]

    first = await cache.get_or_load("mock_server", loader)
    second = await cache.get_or_load("mock_server", loader)

    assert first == second
    assert calls == 1


@pytest.mark.asyncio
async def test_cache_returns_independent_copies():
    cache = ToolRegistryCache()

    await cache.set(
        "mock_server",
        [{"name": "read_document"}],
    )

    result = await cache.get("mock_server")
    result[0]["name"] = "modified"

    cached = await cache.get("mock_server")

    assert cached[0]["name"] == "read_document"


@pytest.mark.asyncio
async def test_cache_rejects_invalid_ttl():
    with pytest.raises(ValueError):
        ToolRegistryCache(ttl=0)


@pytest.mark.asyncio
async def test_cache_metadata():
    cache = ToolRegistryCache()

    await cache.set(
        "mock_server",
        [{"name": "read_document"}],
    )

    info = await cache.get_cache_info()

    assert info["mock_server"]["tool_count"] == 1
    assert info["mock_server"]["valid"] is True

import asyncio


@pytest.mark.asyncio
async def test_cache_expires_after_ttl():
    cache = ToolRegistryCache(ttl=1)

    await cache.set(
        "mock_server",
        [{"name": "read_document"}],
    )

    assert await cache.get("mock_server") is not None

    await asyncio.sleep(1.1)

    assert await cache.get("mock_server") is None


@pytest.mark.asyncio
async def test_concurrent_requests_share_one_loader():
    cache = ToolRegistryCache()
    calls = 0

    async def loader():
        nonlocal calls
        calls += 1
        await asyncio.sleep(0.1)
        return [{"name": "read_document"}]

    results = await asyncio.gather(
        *[
            cache.get_or_load("mock_server", loader)
            for _ in range(10)
        ]
    )

    assert calls == 1
    assert all(result == results[0] for result in results)
