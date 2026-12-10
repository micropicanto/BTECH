from fastapi import FastAPI

from fastapi.middleware.cors import (
    CORSMiddleware
)

from app.core.config import settings

from app.db.database import (
    Base,
    engine
)
from app.db.migrations import migrate_incident_ai_metadata

from app.models.alert import Alert

from app.models.incident import Incident

from app.api.routes import router


Base.metadata.create_all(
    bind=engine
)
migrate_incident_ai_metadata(engine)


app = FastAPI(

    title=settings.app_name,

    version="0.1.0",

    docs_url="/api/docs",

    openapi_url="/api/openapi.json",

    redoc_url="/api/redoc",
)


app.add_middleware(

    CORSMiddleware,

    allow_origins=settings.cors_list,

    allow_credentials=True,

    allow_methods=["*"],

    allow_headers=["*"]
)


app.include_router(
    router,
    prefix="/api"
)


@app.get("/")
def root():

    return {

        "message": "Autonomous SOC API",

        "docs": "/api/docs"
    }