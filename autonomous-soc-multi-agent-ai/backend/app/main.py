from fastapi import Depends, FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.openapi.docs import get_swagger_ui_html, get_redoc_html
from fastapi.responses import HTMLResponse, JSONResponse
from app import auth
from app.api.routes import router, public


app = FastAPI(
    title="Autonomous SOC | Investigation API", version="7.0.0-preview",
    description="Single SOC workspace. Sign in through the dashboard before opening this console. "
                "Browser writes require X-SOC-Request: 1. Wazuh uses separate machine authentication.",
    docs_url=None, openapi_url=None, redoc_url=None,
)


@app.middleware("http")
async def bounds(request: Request, call_next):
    if request.method not in {"GET", "HEAD", "OPTIONS"}:
        size = 0
        chunks = []
        async for chunk in request.stream():
            size += len(chunk)
            if size > 65536:
                return JSONResponse({"detail": "Payload too large"}, 413)
            chunks.append(chunk)
        request._body = b"".join(chunks)
    response = await call_next(request)
    response.headers.update({"Cache-Control": "private, no-store", "X-Content-Type-Options": "nosniff",
                             "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer"})
    return response


@app.exception_handler(RequestValidationError)
async def invalid(request, exc):
    return JSONResponse({"detail": "Invalid request fields"}, 422)


def register(group, dependencies):
    for route in group.routes:
        path = route.path
        if not route.tags:
            route.tags = [next((tag for key, tag in [
                ("/health","System Health"), ("/integrations","Wazuh Integration"),
                ("/knowledge","Knowledge Base"), ("/cti","Threat Intelligence"),
                ("/incidents","Incident Correlation"), ("/correlation","Incident Correlation"),
                ("/dashboard","Reports and Dashboard"), ("/investigat","AI Investigation"),
                ("/alerts","Alert Management")] if key in path), "AI Investigation")]
        route.summary = route.summary or {
            "cases":"List correlated incidents or inspect a case",
            "event_review":"Read event-time correlation evidence",
            "wazuh_webhook":"Ingest a Wazuh alert and route eligible events",
            "investigate":"Run the advisory investigation graph",
            "get_investigation":"Read the latest saved investigation and report evidence",
            "health":"Check service liveness without loading models",
            "knowledge_search":"Retrieve cited knowledge passages",
        }.get(route.name, route.name.replace("_"," ").capitalize())
        route.response_description = route.summary + " — successful result"
        route.description = route.description or (
            "Provide a JSON body matching the schema." if route.body_field else
            "Read-only operation." if "GET" in route.methods else "Requires a same-origin request.")
        if path != "/health":
            route.responses.update({code: {"description": message} for code, message in [
                (401,"Missing or invalid credentials"), (403,"Insufficient permission or invalid origin"),
                (422,"Invalid fields"), (429,"Request budget exhausted"), (503,"Service unavailable")]})
            if "POST" in route.methods:
                route.responses[413] = {"description": "Request exceeds 64 KiB"}
            if "{alert_id}" in path:
                route.responses[404] = {"description": "No matching record"}
    app.include_router(group, prefix="/api", dependencies=dependencies)


register(auth.router, [])
register(public, [])
register(router, [Depends(auth.current)])
restricted = [Depends(auth.admin)]


@app.get("/api/openapi.json", dependencies=restricted, include_in_schema=False)
def schema():
    return app.openapi()


@app.get("/api/docs", dependencies=restricted, include_in_schema=False)
def docs():
    html = get_swagger_ui_html(openapi_url="/api/openapi.json", title="Autonomous SOC API")
    return HTMLResponse(html.body.decode().replace("SwaggerUIBundle({",
        "SwaggerUIBundle({requestInterceptor: r => {r.headers['X-SOC-Request']='1';return r;},"))


@app.get("/api/redoc", dependencies=restricted, include_in_schema=False)
def redoc():
    return get_redoc_html(openapi_url="/api/openapi.json", title="Autonomous SOC API")
