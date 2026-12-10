"""Sign up, sign in, sign out, and who am I.

The session cookie is HttpOnly (no script can read it), SameSite=Lax (a form on
another site cannot post with it), Secure whenever the request is https, and it
carries no user id: the token is random and only its hash is stored.

Every mutating endpoint behind a session also needs the CSRF token that was
issued with the session, sent in the X-CSRF-Token header.
"""
from __future__ import annotations

import secrets

from fastapi import APIRouter, Depends, Request, Response
from pydantic import BaseModel, Field

from app.core.errors import PostureError
from app.services.accounts import SESSION_COOKIE, AccountError, Accounts, User
from app.web.deps import Services, get_services

router = APIRouter(prefix="/api/auth")
CSRF_COOKIE = "posture_csrf"
CSRF_HEADER = "x-csrf-token"


class SignupBody(BaseModel):
    email: str = Field(..., description="Where the account lives")
    name: str = Field(..., description="What to call you")
    phone: str = Field(..., description="Collected, not verified")
    password: str = Field(..., description="At least 10 characters")


class SigninBody(BaseModel):
    email: str
    password: str


class AccountProblem(PostureError):
    status_code = 400


def accounts_for(services: Services) -> Accounts:
    existing = getattr(services, "accounts", None)
    if existing is not None:
        return existing
    created = Accounts(services.database)
    services.accounts = created  # type: ignore[attr-defined]
    return created


def client_address(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for", "")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def current_user(request: Request, services: Services) -> User | None:
    accounts = accounts_for(services)
    return accounts.user_for_token(request.cookies.get(SESSION_COOKIE, ""))


def _set_session(response: Response, token: str, secure: bool) -> None:
    response.set_cookie(
        SESSION_COOKIE,
        token,
        max_age=14 * 86_400,
        httponly=True,
        secure=secure,
        samesite="lax",
        path="/",
    )
    # Readable by the page on purpose: it is the double-submit half of the CSRF
    # check, and it is worthless on its own.
    response.set_cookie(
        CSRF_COOKIE,
        secrets.token_urlsafe(24),
        max_age=14 * 86_400,
        httponly=False,
        secure=secure,
        samesite="lax",
        path="/",
    )


def _require_csrf(request: Request) -> None:
    cookie = request.cookies.get(CSRF_COOKIE, "")
    header = request.headers.get(CSRF_HEADER, "")
    if not cookie or not header or not secrets.compare_digest(cookie, header):
        raise AccountProblem("That request was missing its security token. Reload the page and try again.")


def _me(user: User) -> dict:
    return {"id": user.id, "email": user.email, "name": user.name, "phone": user.phone, "provider": user.provider}


@router.post("/signup")
async def signup(body: SignupBody, request: Request, response: Response, services: Services = Depends(get_services)):
    accounts = accounts_for(services)
    try:
        user = accounts.sign_up(body.email, body.name, body.phone, body.password)
    except AccountError as exc:
        raise AccountProblem(str(exc)) from exc
    token = accounts.start_session(user, request.headers.get("user-agent", ""))
    _set_session(response, token, request.url.scheme == "https")
    return {"user": _me(user)}


@router.post("/signin")
async def signin(body: SigninBody, request: Request, response: Response, services: Services = Depends(get_services)):
    accounts = accounts_for(services)
    try:
        user = accounts.sign_in(body.email, body.password, client_address(request))
    except AccountError as exc:
        raise AccountProblem(str(exc)) from exc
    # A fresh token every time, so a token planted before sign-in is worthless.
    token = accounts.start_session(user, request.headers.get("user-agent", ""))
    _set_session(response, token, request.url.scheme == "https")
    return {"user": _me(user)}


@router.post("/signout")
async def signout(request: Request, response: Response, services: Services = Depends(get_services)):
    _require_csrf(request)
    accounts = accounts_for(services)
    accounts.end_session(request.cookies.get(SESSION_COOKIE, ""))
    response.delete_cookie(SESSION_COOKIE, path="/")
    response.delete_cookie(CSRF_COOKIE, path="/")
    return {"signed_out": True}


@router.get("/me")
async def me(request: Request, services: Services = Depends(get_services)):
    user = current_user(request, services)
    return {"user": _me(user) if user else None}
