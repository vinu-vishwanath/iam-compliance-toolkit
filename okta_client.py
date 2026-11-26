"""Minimal, read-only Okta Management API client shared by the audit scripts.

Only GET requests are made. Nothing in this toolkit creates, changes or
deletes anything in Okta.

Authentication (set as environment variables, never hard-code them):
    OKTA_ORG_URL       e.g. https://integrator-1234567.okta.com
    OKTA_ACCESS_TOKEN  OAuth 2.0 access token (preferred by Okta), or
    OKTA_API_TOKEN     SSWS API token (simpler for a free test org)
"""

import os
import time

import requests


class OktaClient:
    def __init__(self, org_url, token, scheme="SSWS", timeout=30):
        self.base = org_url.rstrip("/")
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers.update(
            {
                "Accept": "application/json",
                "Authorization": f"{scheme} {token}",
            }
        )

    @classmethod
    def from_env(cls):
        org_url = os.environ.get("OKTA_ORG_URL")
        access_token = os.environ.get("OKTA_ACCESS_TOKEN")
        api_token = os.environ.get("OKTA_API_TOKEN")
        if not org_url or not (access_token or api_token):
            raise SystemExit(
                "Set OKTA_ORG_URL and either OKTA_ACCESS_TOKEN or OKTA_API_TOKEN, "
                "or run with --demo to use built-in sample data."
            )
        if access_token:
            return cls(org_url, access_token, scheme="Bearer")
        return cls(org_url, api_token, scheme="SSWS")

    def _get(self, url, params=None, max_retries=5):
        """GET with basic handling of Okta rate limits (HTTP 429)."""
        for attempt in range(max_retries):
            response = self.session.get(url, params=params, timeout=self.timeout)
            if response.status_code == 429:
                reset = response.headers.get("X-Rate-Limit-Reset", "")
                if reset.isdigit():
                    wait = max(1, int(reset) - int(time.time()))
                else:
                    wait = 2 ** attempt
                time.sleep(min(wait, 60))
                continue
            response.raise_for_status()
            return response
        raise RuntimeError(f"Still rate limited after {max_retries} attempts: {url}")

    def _paginate(self, path, params=None):
        """Follow Okta's Link: rel="next" headers until all pages are read."""
        url = f"{self.base}{path}"
        while url:
            response = self._get(url, params=params)
            params = None  # the next link already carries the query string
            yield from response.json()
            url = response.links.get("next", {}).get("url")

    def list_users(self):
        """All users except DEPROVISIONED ones (Okta's default behaviour)."""
        return self._paginate("/api/v1/users", params={"limit": 200})

    def list_factors(self, user_id):
        return self._get(f"{self.base}/api/v1/users/{user_id}/factors").json()

    def list_roles(self, user_id):
        return self._get(f"{self.base}/api/v1/users/{user_id}/roles").json()


def get_client(demo):
    """Return the live Okta client, or the offline demo client."""
    if demo:
        from sample_data import DemoClient

        return DemoClient()
    return OktaClient.from_env()
