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
            timeout=60,
        )
        response.raise_for_status()
        payload = response.json()
        if not isinstance(payload, dict):
            return None

        generated = payload.get("response")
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

            payload = response.json()
            if not isinstance(payload, dict):
                raise ValueError("Invalid response from Ollama model list.")

            models = payload.get("models", [])
            if not isinstance(models, list):
                raise ValueError("Invalid model list from Ollama.")

            available_models = {
                model.get("name")
                for model in models
                if isinstance(model, dict)
            }
            if settings.ollama_model not in available_models:
                return {
                    "enabled": True,
                    "status": "model_missing",
                    "model": settings.ollama_model,
                }

            return {

                "enabled": True,

                "status": "available",

                "model": settings.ollama_model
            }


    except (httpx.HTTPError, ValueError, TypeError) as exc:

        return {

            "enabled": True,

            "status": "unavailable",

            "error": str(exc)
        }