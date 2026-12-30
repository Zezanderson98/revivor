from __future__ import annotations

import unittest
from unittest.mock import AsyncMock, patch

import httpx

import app as dashboard_app


class RevivorProxyTests(unittest.IsolatedAsyncioTestCase):
    async def test_report_proxy_preserves_pdf_body_and_content_type(self) -> None:
        upstream = httpx.Response(
            200,
            content=b"%PDF-1.4 test",
            headers={"content-type": "application/pdf"},
        )
        client = AsyncMock()
        client.request.return_value = upstream
        client_context = AsyncMock()
        client_context.__aenter__.return_value = client

        with patch.object(dashboard_app.httpx, "AsyncClient", return_value=client_context):
            response = await dashboard_app._proxy_revivor_agent(
                "GET", "/api/revivor/report/audit.pdf"
            )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.body, b"%PDF-1.4 test")
        self.assertEqual(response.media_type, "application/pdf")

    async def test_agent_failure_is_reported_as_service_unavailable(self) -> None:
        client = AsyncMock()
        client.request.side_effect = httpx.ConnectError("refused")
        client_context = AsyncMock()
        client_context.__aenter__.return_value = client

        with (
            patch.object(dashboard_app.httpx, "AsyncClient", return_value=client_context),
            self.assertRaises(dashboard_app.HTTPException) as raised,
        ):
            await dashboard_app._proxy_revivor_agent(
                "POST", "/api/revivor/scan"
            )

        self.assertEqual(raised.exception.status_code, 503)
