from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from app.db.mongodb import mongodb
from app.db.redis import redis_client

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup
    await mongodb.connect()
    await redis_client.connect()
    yield
    # Shutdown
    await mongodb.close()
    await redis_client.close()

app = FastAPI(
    title="VeriShade API",
    description="Universal Trust & Authenticity Intelligence System",
    version="0.1.0",
    lifespan=lifespan
)

from app.routers import scanner, discovery
app.include_router(scanner.router, prefix="/api/v1", tags=["scanner"])
app.include_router(discovery.router, prefix="/api/v1/discovery", tags=["discovery"])

# CORS configuration
origins = [
    "http://localhost:3000",
    "http://localhost:5173",
    "http://localhost:5174",
    "http://localhost:5179",
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.get("/")
async def root():
    return {"message": "Welcome to VeriShade Trust Engine API"}

@app.get("/health")
async def health_check():
    return {"status": "healthy"}
