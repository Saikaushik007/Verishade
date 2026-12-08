from pydantic import BaseModel, ConfigDict, Field
from typing import List, Optional, Dict, Any
from datetime import datetime

class EvidenceItem(BaseModel):
    category: str  # Metadata, Compression, Noise, etc.
    status: str  # verified, suspicious, fake, inconclusive
    description: str
    score_impact: float  # -1.0 to 1.0
    evidence_type: str = "unknown"
    method: Optional[str] = None
    limitations: Optional[str] = None

class Transformation(BaseModel):
    type: str # resize, re-encode, crop
    confidence: float
    details: Dict[str, Any]

class AnalysisResult(BaseModel):
    id: str = Field(..., alias="_id")
    owner_id: Optional[str] = None
    case_id: Optional[str] = None
    filename: str
    file_type: str
    upload_timestamp: datetime
    
    trust_score: float = Field(..., ge=0.0, le=100.0)
    processed_time: Optional[float] = None
    verdict: str  # Inconclusive, Suspicious Indicators, Strong Manipulation Indicators, Likely Authentic — With Limitations, Strong Supporting Evidence
    
    evidence_chain: List[EvidenceItem]
    transformations: List[Transformation]
    
    metadata: Dict[str, Any]
    ingestion: Dict[str, Any] = Field(default_factory=dict)
    artifacts: Dict[str, Any] = Field(default_factory=dict)
    correlation: Dict[str, Any] = Field(default_factory=dict)
    provenance: Dict[str, Any] = Field(default_factory=dict)
    discovery: Dict[str, Any] = Field(default_factory=dict)
    
    model_config = ConfigDict(
        populate_by_name=True,
        json_schema_extra={
            "example": {
                "id": "12345",
                "filename": "evidence.jpg",
                "trust_score": 50.0,
                "verdict": "Inconclusive",
            }
        },
    )
