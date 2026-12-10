"""Single-owner OAuth provider: static client, ephemeral one-time grants, signed access tokens."""
import os
import time
import secrets
import hmac
import hashlib
import base64
import re
from urllib.parse import urlencode, urlsplit

import httpx
import jwt
from fastmcp.server.auth.auth import OAuthProvider, AccessToken
from mcp.server.auth.provider import (
    AuthorizationCode, AuthorizeError, TokenError, construct_redirect_uri,
)
from mcp.server.auth.settings import ClientRegistrationOptions
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
from starlette.responses import RedirectResponse, HTMLResponse, PlainTextResponse
from starlette.routing import Route

SCOPE = "read:user"
TTL = 3600

class PrivateOAuth(OAuthProvider):
    def __init__(self, base_url, owner):
        super().__init__(
            base_url=base_url,
            required_scopes=[SCOPE],
            client_registration_options=ClientRegistrationOptions(
                enabled=False, valid_scopes=[SCOPE], default_scopes=[SCOPE]
            ),
        )
        self.origin = base_url
        self.audience = base_url + "/mcp"
        self.owner = owner
        self.signing_key = os.environ["MCP_JWT_SIGNING_KEY"]
        self.client_id = os.environ["MCP_CLIENT_ID"]
        self.client_secret = os.environ["MCP_CLIENT_SECRET"]
        self.callback = os.environ["MCP_CLIENT_REDIRECT_URI"]
        url = urlsplit(self.callback)
        if (url.scheme != "https" or url.netloc != "chatgpt.com"
            or url.query or url.fragment or not (
                url.path == "/connector_platform_oauth_redirect"
                or re.fullmatch(r"/connector/oauth/[A-Za-z0-9_-]+", url.path)
            )):
            raise RuntimeError("Set exact ChatGPT OAuth callback URI")
        if len(self.signing_key) < 32 or len(self.client_secret) < 32:
            raise RuntimeError("OAuth secrets must be at least 32 characters")
        self.github_id = os.environ["GITHUB_OAUTH_CLIENT_ID"]
        self.github_secret = os.environ["GITHUB_OAUTH_CLIENT_SECRET"]
        self.github_callback = base_url + "/auth/callback"
        self.pending = {}
        self.codes = {}

    def prune(self):
        now = time.time()
        for k, v in list(self.pending.items()):
            if v["expires"] <= now:
                self.pending.pop(k, None)
        for k, v in list(self.codes.items()):
            if v.expires_at <= now:
                self.codes.pop(k, None)

    async def get_client(self, client_id):
        if client_id != self.client_id:
            return None
        return OAuthClientInformationFull(
            client_id=self.client_id, client_secret=self.client_secret,
            redirect_uris=[self.callback], scope=SCOPE,
            grant_types=["authorization_code"], response_types=["code"],
            token_endpoint_auth_method="client_secret_post",
        )

    async def register_client(self, client_info):
        raise NotImplementedError("Dynamic registration disabled")

    async def authorize(self, client, params):
        self.prune()
        if str(params.redirect_uri) != self.callback:
            raise AuthorizeError("invalid_request", "Redirect URI mismatch")
        if params.resource not in (None, self.audience):
            raise AuthorizeError("invalid_target", "Resource mismatch")
        if set(params.scopes or [SCOPE]) != {SCOPE}:
            raise AuthorizeError("invalid_scope", "Unsupported scope")
        if len(self.pending) >= 128 or len(self.codes) >= 128:
            raise AuthorizeError("temporarily_unavailable", "Try again")
        state = secrets.token_urlsafe(32)
        self.pending[state] = {"params": params, "expires": time.time()+300,
                               "browser": None, "verifier": secrets.token_urlsafe(48)}
        return self.origin + "/auth/start?" + urlencode({"state": state})

    async def start(self, request):
        self.prune()
        state = request.query_params.get("state", "")
        tx = self.pending.get(state)
        if not tx or tx["browser"] is not None:
            return PlainTextResponse("Invalid or expired login", status_code=400)
        browser = secrets.token_urlsafe(32)
        tx["browser"] = browser
        # Explicit confirmation protects against silently authorizing another party's login.
        response = HTMLResponse(
            '<!doctype html><title>GaggleMCP authorization</title>'
            '<h1>Connect private GaggleMCP to ChatGPT</h1>'
            '<p>Allow ChatGPT to access your Kaggle notebooks and datasets?</p>'
            '<form method="post" action="/auth/continue">'
            '<input type="hidden" name="state" value="' + state + '">'
            '<button type="submit">Authorize with GitHub</button></form>',
            headers={"Cache-Control":"no-store", "Content-Security-Policy":"default-src 'none'; form-action 'self'; frame-ancestors 'none'", "Referrer-Policy":"no-referrer"}
        )
        response.set_cookie("__Host-gaggle_oauth", browser, secure=True, httponly=True,
                            samesite="lax", max_age=300, path="/")
        return response

    def bound(self, request, tx):
        cookie = request.cookies.get("__Host-gaggle_oauth", "")
        return bool(tx and tx["browser"] and hmac.compare_digest(cookie, tx["browser"]))

    async def continue_login(self, request):
        self.prune()
        form = await request.form()
        state = str(form.get("state", ""))
        tx = self.pending.get(state)
        if not self.bound(request, tx):
            return PlainTextResponse("Invalid login", status_code=400)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(tx["verifier"].encode()).digest()).decode().rstrip("=")
        return RedirectResponse("https://github.com/login/oauth/authorize?" + urlencode({
            "client_id": self.github_id, "redirect_uri": self.github_callback,
            "scope": SCOPE, "state": state, "code_challenge": challenge,
            "code_challenge_method": "S256",
        }), status_code=303, headers={"Cache-Control":"no-store"})

    async def github_return(self, request):
        self.prune()
        state = request.query_params.get("state", "")
        tx = self.pending.get(state)
        if not self.bound(request, tx):
            return PlainTextResponse("Invalid or expired login", status_code=400)
        self.pending.pop(state, None)
        params = tx["params"]
        upstream_code = request.query_params.get("code")
        login = None
        if upstream_code and not request.query_params.get("error"):
            try:
                async with httpx.AsyncClient(timeout=15) as client:
                    res = await client.post("https://github.com/login/oauth/access_token",
                        data={"client_id": self.github_id, "client_secret": self.github_secret,
                              "code": upstream_code, "redirect_uri": self.github_callback,
                              "code_verifier": tx["verifier"]},
                        headers={"Accept":"application/json"})
                    res.raise_for_status()
                    token = res.json().get("access_token")
                    if token:
                        profile = await client.get("https://api.github.com/user",
                            headers={"Authorization":"Bearer "+token,"Accept":"application/vnd.github+json"})
                        profile.raise_for_status()
                        login = profile.json().get("login")
            except (httpx.HTTPError, ValueError, TypeError):
                pass
        if isinstance(login, str) and login.casefold() == self.owner and len(self.codes) < 128:
            code = secrets.token_urlsafe(32)
            self.codes[code] = AuthorizationCode(
                code=code, client_id=self.client_id, scopes=[SCOPE],
                expires_at=time.time()+90, code_challenge=params.code_challenge,
                redirect_uri=params.redirect_uri,
                redirect_uri_provided_explicitly=params.redirect_uri_provided_explicitly,
                resource=self.audience,
            )
            target = construct_redirect_uri(self.callback, code=code, state=params.state)
        else:
            target = construct_redirect_uri(self.callback, error="access_denied", state=params.state)
        response = RedirectResponse(target, status_code=303, headers={"Cache-Control":"no-store","Referrer-Policy":"no-referrer"})
        response.delete_cookie("__Host-gaggle_oauth", path="/", secure=True, httponly=True, samesite="lax")
        return response

    async def load_authorization_code(self, client, authorization_code):
        self.prune()
        code = self.codes.get(authorization_code)
        return code if code and code.client_id == client.client_id else None

    async def exchange_authorization_code(self, client, authorization_code):
        # SDK checks client authentication, PKCE and redirect URI before this hook.
        code = self.codes.pop(authorization_code.code, None)
        if not code or code.expires_at <= time.time() or code.client_id != client.client_id:
            raise TokenError("invalid_grant", "Code expired or consumed")
        now = int(time.time())
        token = jwt.encode({
            "iss":self.origin, "aud":self.audience, "sub":self.owner,
            "client_id":self.client_id, "scope":SCOPE, "iat":now, "exp":now+TTL,
            "jti":secrets.token_urlsafe(24), "kind":"access",
        }, self.signing_key, algorithm="HS256")
        return OAuthToken(access_token=token, token_type="Bearer", expires_in=TTL, scope=SCOPE)

    async def load_access_token(self, token):
        try:
            claims = jwt.decode(token, self.signing_key, algorithms=["HS256"],
                                issuer=self.origin, audience=self.audience,
                                options={"require":["exp","iat","sub","jti","iss","aud"]})
            if (claims.get("kind") != "access" or claims.get("sub") != self.owner
                or claims.get("client_id") != self.client_id or claims.get("scope") != SCOPE):
                return None
            return AccessToken(token=token, client_id=self.client_id, scopes=[SCOPE],
                               expires_at=claims["exp"], resource=self.audience,
                               claims={**claims,"login":self.owner})
        except (jwt.PyJWTError, ValueError, TypeError):
            return None

    async def load_refresh_token(self, client, refresh_token):
        return None

    async def exchange_refresh_token(self, client, refresh_token, scopes):
        raise TokenError("unsupported_grant_type", "Sign in again")

    async def revoke_token(self, token):
        raise NotImplementedError("Short-lived stateless tokens expire automatically; rotate signing key for emergency revocation")

    def get_routes(self, mcp_path=None):
        return super().get_routes(mcp_path) + [
            Route("/auth/start", self.start, methods=["GET"]),
            Route("/auth/continue", self.continue_login, methods=["POST"]),
            Route("/auth/callback", self.github_return, methods=["GET"]),
        ]
