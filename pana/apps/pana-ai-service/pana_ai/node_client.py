from __future__ import annotations
from typing import Any
import httpx


class NodeOfflineError(Exception):
    """Raised when the PANA node REST API is unreachable."""


class ReadOnlyNodeClient:
    """Strictly read-only client for the PANA node REST API (never touches keys or consensus)."""

    def __init__(self, base_url: str, timeout: float = 5.0):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    async def _get(self, path: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        url = f"{self.base_url}{path}"
        try:
            async with httpx.AsyncClient(timeout=self.timeout, trust_env=False) as client:
                resp = await client.get(url, params=params)
                resp.raise_for_status()
                return resp.json()
        except (httpx.HTTPError, ValueError) as exc:
            raise NodeOfflineError(f"Failed querying PANA node at {url}: {exc}") from exc

    async def health(self) -> dict[str, Any]:
        return await self._get("/health")

    async def chain_summary(self) -> dict[str, Any]:
        return await self._get("/api/v1/chain/summary")

    async def recent_blocks(self, limit: int = 20) -> dict[str, Any]:
        return await self._get("/api/v1/blocks", params={"limit": limit})

    async def get_block(self, block_id: str) -> dict[str, Any]:
        return await self._get(f"/api/v1/blocks/{block_id}")

    async def get_tx(self, txid: str) -> dict[str, Any]:
        return await self._get(f"/api/v1/tx/{txid}")

    async def get_address(self, address: str) -> dict[str, Any]:
        return await self._get(f"/api/v1/address/{address}")

    async def get_mempool(self) -> dict[str, Any]:
        return await self._get("/api/v1/mempool")

    async def get_peers(self) -> dict[str, Any]:
        return await self._get("/api/v1/peers")

    async def get_security_events(self, limit: int = 100) -> dict[str, Any]:
        return await self._get("/api/v1/security/events", params={"limit": limit})
