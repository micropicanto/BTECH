import httpx

from app.core.config import settings


def ollama_generate(prompt: str) -> str | None:
    if not settings.ollama_enabled:
        return None

    try:
        response = httpx.post(
            f"{settings.ollama_base_url}/api/generate",
            json={
                "model": settings.ollama_model,
                "prompt": prompt,
                "stream": False,
            },
            timeout=20,
        )
        response.raise_for_status()
        generated = response.json().get("response")
        return generated.strip() if isinstance(generated, str) else None
    except (httpx.HTTPError, ValueError):
        return None


async def ollama_health():

    if not settings.ollama_enabled:

        return {
            "enabled": False,
            "status": "disabled"
        }


    try:

        async with httpx.AsyncClient(
            timeout=3
        ) as client:

            response = await client.get(
                f"{settings.ollama_base_url}/api/tags"
            )

            response.raise_for_status()


            return {

                "enabled": True,

                "status": "available",

                "model": settings.ollama_model
            }


    except Exception as exc:

        return {

            "enabled": True,

            "status": "unavailable",

            "error": str(exc)
        }