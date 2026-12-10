"""Read-only Forensic Validation & Limitations Summary Service (Stage 9.4).

Serves an auditable, schema-validated transparency manifest for investigators.
Performs ZERO runtime benchmark execution, ZERO filesystem reads, and ZERO
trust-score modifications. Dynamically reflects only live boolean analyzer
feature flags alongside recorded Stage 9.0-9.3 synthetic validation evidence.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

from app.core.config import get_settings


class AnalyzerRuntimeConfig(BaseModel):
    tier: Literal["core", "experimental"]
    enabled: bool
    trust_score_impact: float
    supported_formats: list[str]
    enabled_implies_validated: bool = False


class AnalyzerMeasuredSnapshot(BaseModel):
    benchmark_stage: str
    experiment_id: str
    manifest_sha256: str
    evaluation_status: Literal[
        "exploratory_synthetic",
        "external_corpus_pending_validation",
        "external_evaluation_eligible",
    ]
    positives: int
    negatives: int
    recall_tpr: float | None = None
    fpr: float | None = None
    tpr_ci95: list[float] | None = None
    fpr_ci95: list[float] | None = None
    hard_negative_fpr: float | None = None
    note: str


class AnalyzerValidationCard(BaseModel):
    analyzer_id: str
    display_name: str
    runtime_configuration: AnalyzerRuntimeConfig
    evidence_state: Literal["measured_synthetic", "measured_external", "unavailable"]
    evaluation_status: Literal[
        "exploratory_synthetic",
        "external_corpus_pending_validation",
        "external_evaluation_eligible",
        "unavailable",
    ]
    external_evaluation_eligibility: Literal[
        "not_evaluated_externally",
        "pending_validation",
        "eligible",
        "unavailable",
    ]
    measured_snapshots: list[AnalyzerMeasuredSnapshot] = Field(default_factory=list)
    documented_limitations: list[str] = Field(default_factory=list)


class ForensicValidationSummaryResponse(BaseModel):
    schema_version: str = "9.4.0"
    overall_evaluation_status: Literal[
        "exploratory_synthetic",
        "external_corpus_pending_validation",
        "external_evaluation_eligible",
    ] = "exploratory_synthetic"
    external_evaluation_eligibility: Literal[
        "not_evaluated_externally",
        "pending_validation",
        "eligible",
    ] = "not_evaluated_externally"
    independent_external_samples: int = 0
    scientific_disclosures: list[str]
    phash_calibration_summary: dict[str, object]
    analyzers: list[AnalyzerValidationCard]


_STAGE91_EXP_ID = "exp_d02af7a67fd02b59"
_STAGE91_MANIFEST_SHA = "6c2335673b8f950f0c7747c28455662de822b3c16906ef7b571b4ea37e640793"
_STAGE92_EXP_ID = "exp92_0539ba7653e9b4d1"
_STAGE92_MANIFEST_SHA = "7c699eecc9f8aa6604f53ad48e80eba0f39305b529a2e9551e2fd91dba5acfa6"


def get_forensic_validation_summary() -> ForensicValidationSummaryResponse:
    """Build the read-only investigator validation summary from live feature flags and recorded evidence."""
    cfg = get_settings()

    analyzers = [
        AnalyzerValidationCard(
            analyzer_id="ela_core_jpeg",
            display_name="JPEG Error Level Analysis (ELA)",
            runtime_configuration=AnalyzerRuntimeConfig(
                tier="core",
                enabled=True,
                trust_score_impact=-0.08,
                supported_formats=["JPEG"],
                enabled_implies_validated=False,
            ),
            evidence_state="measured_synthetic",
            evaluation_status="exploratory_synthetic",
            external_evaluation_eligibility="not_evaluated_externally",
            measured_snapshots=[
                AnalyzerMeasuredSnapshot(
                    benchmark_stage="Stage 9.1 Evaluation Split",
                    experiment_id=_STAGE91_EXP_ID,
                    manifest_sha256=_STAGE91_MANIFEST_SHA,
                    evaluation_status="exploratory_synthetic",
                    positives=8,
                    negatives=13,
                    recall_tpr=1.0,
                    fpr=0.0,
                    tpr_ci95=[0.6756, 1.0],
                    fpr_ci95=[0.0, 0.2281],
                    hard_negative_fpr=0.0,
                    note="Controlled synthetic noise-splice positives; wide 95% Wilson CI due to small n.",
                ),
                AnalyzerMeasuredSnapshot(
                    benchmark_stage="Stage 9.2 Robustness (jpeg_q60 / repeated_jpeg_85_70)",
                    experiment_id=_STAGE92_EXP_ID,
                    manifest_sha256=_STAGE92_MANIFEST_SHA,
                    evaluation_status="exploratory_synthetic",
                    positives=5,
                    negatives=10,
                    recall_tpr=0.0,
                    fpr=0.0,
                    tpr_ci95=[0.0, 0.4345],
                    fpr_ci95=[0.0, 0.2775],
                    hard_negative_fpr=0.0,
                    note="TPR dropped from 1.0 to 0.0 under Q60 and repeated Q85->Q70 recompression; N/A on PNG.",
                ),
            ],
            documented_limitations=[
                "JPEG-only indicator; not applicable to PNG or WebP images.",
                "Loses sensitivity under uniform low-quality (Q60) or repeated JPEG recompression.",
                "Does not reliably detect a lower-quality (Q60) patch pasted into a higher-quality (Q95) host.",
                "Low-weight indicator (-0.08 max impact); never standalone proof of manipulation.",
            ],
        ),
        AnalyzerValidationCard(
            analyzer_id="noise_residual",
            display_name="Noise-Residual Inconsistency Analyzer",
            runtime_configuration=AnalyzerRuntimeConfig(
                tier="experimental",
                enabled=bool(cfg.VERISHADE_ANALYZER_NOISE_RESIDUAL_ENABLED),
                trust_score_impact=0.0,
                supported_formats=["JPEG", "PNG", "WEBP"],
                enabled_implies_validated=False,
            ),
            evidence_state="measured_synthetic",
            evaluation_status="exploratory_synthetic",
            external_evaluation_eligibility="not_evaluated_externally",
            measured_snapshots=[
                AnalyzerMeasuredSnapshot(
                    benchmark_stage="Stage 9.1 Evaluation Split",
                    experiment_id=_STAGE91_EXP_ID,
                    manifest_sha256=_STAGE91_MANIFEST_SHA,
                    evaluation_status="exploratory_synthetic",
                    positives=8,
                    negatives=13,
                    recall_tpr=1.0,
                    fpr=0.0,
                    tpr_ci95=[0.6756, 1.0],
                    fpr_ci95=[0.0, 0.2281],
                    hard_negative_fpr=0.0,
                    note="Experimental only (score_impact = 0.0); synthetic controls do not establish wild camera accuracy.",
                ),
                AnalyzerMeasuredSnapshot(
                    benchmark_stage="Stage 9.2 Robustness (repeated_jpeg_85_70)",
                    experiment_id=_STAGE92_EXP_ID,
                    manifest_sha256=_STAGE92_MANIFEST_SHA,
                    evaluation_status="exploratory_synthetic",
                    positives=5,
                    negatives=10,
                    recall_tpr=1.0,
                    fpr=0.1,
                    tpr_ci95=[0.5655, 1.0],
                    fpr_ci95=[0.0179, 0.4042],
                    hard_negative_fpr=0.2,
                    note="FPR rose to 0.10 (1/10) under repeated JPEG Q85->Q70 recompression.",
                ),
            ],
            documented_limitations=[
                "Experimental indicator strictly isolated at trust_score_impact = 0.0.",
                "Evaluated on exploratory synthetic scenes only; wild real-world generalization is unestablished.",
                "Repeated JPEG recompression can elevate false positives on authentic controls.",
            ],
        ),
        AnalyzerValidationCard(
            analyzer_id="jpeg_dqt_ghost",
            display_name="JPEG DQT & Multi-Quality Ghost Analyzer",
            runtime_configuration=AnalyzerRuntimeConfig(
                tier="experimental",
                enabled=bool(cfg.VERISHADE_ANALYZER_JPEG_GHOST_ENABLED),
                trust_score_impact=0.0,
                supported_formats=["JPEG"],
                enabled_implies_validated=False,
            ),
            evidence_state="measured_synthetic",
            evaluation_status="exploratory_synthetic",
            external_evaluation_eligibility="not_evaluated_externally",
            measured_snapshots=[
                AnalyzerMeasuredSnapshot(
                    benchmark_stage="Stage 9.1 Evaluation Split",
                    experiment_id=_STAGE91_EXP_ID,
                    manifest_sha256=_STAGE91_MANIFEST_SHA,
                    evaluation_status="exploratory_synthetic",
                    positives=8,
                    negatives=13,
                    recall_tpr=0.0,
                    fpr=0.0,
                    tpr_ci95=[0.0, 0.3244],
                    fpr_ci95=[0.0, 0.2281],
                    hard_negative_fpr=0.0,
                    note="0.0 TPR on noise-floor splices without dual-compression quality mismatch.",
                ),
            ],
            documented_limitations=[
                "Experimental indicator strictly isolated at trust_score_impact = 0.0.",
                "JPEG-only structural indicator; marked not applicable on PNG and WebP inputs.",
                "Does not detect manipulations that lack differential JPEG quantization history.",
            ],
        ),
        AnalyzerValidationCard(
            analyzer_id="copy_move",
            display_name="Copy-Move Region Similarity Analyzer",
            runtime_configuration=AnalyzerRuntimeConfig(
                tier="experimental",
                enabled=bool(cfg.VERISHADE_ANALYZER_COPY_MOVE_ENABLED),
                trust_score_impact=0.0,
                supported_formats=["JPEG", "PNG", "WEBP"],
                enabled_implies_validated=False,
            ),
            evidence_state="measured_synthetic",
            evaluation_status="exploratory_synthetic",
            external_evaluation_eligibility="not_evaluated_externally",
            measured_snapshots=[
                AnalyzerMeasuredSnapshot(
                    benchmark_stage="Stage 9.1 Evaluation Split",
                    experiment_id=_STAGE91_EXP_ID,
                    manifest_sha256=_STAGE91_MANIFEST_SHA,
                    evaluation_status="exploratory_synthetic",
                    positives=8,
                    negatives=13,
                    recall_tpr=0.0,
                    fpr=0.2308,
                    tpr_ci95=[0.0, 0.3244],
                    fpr_ci95=[0.0818, 0.5026],
                    hard_negative_fpr=0.6,
                    note="0.60 FPR on authentic hard-negative controls (periodic textures, grids, sharp edges).",
                ),
                AnalyzerMeasuredSnapshot(
                    benchmark_stage="Stage 9.2 Robustness (repeated_jpeg_85_70)",
                    experiment_id=_STAGE92_EXP_ID,
                    manifest_sha256=_STAGE92_MANIFEST_SHA,
                    evaluation_status="exploratory_synthetic",
                    positives=5,
                    negatives=10,
                    recall_tpr=0.0,
                    fpr=0.8,
                    tpr_ci95=[0.0, 0.4345],
                    fpr_ci95=[0.4902, 0.9433],
                    hard_negative_fpr=0.8,
                    note="FPR escalated to 0.80 (8/10) under repeated JPEG recompression; disabled by default.",
                ),
            ],
            documented_limitations=[
                "Disabled by default in production and strictly isolated at trust_score_impact = 0.0.",
                "High false-positive rate on authentic periodic patterns, textures, and repeated JPEG resaves.",
                "Disabled status does not imply passed validation; enabled opt-in output is never proof of cloning.",
            ],
        ),
    ]

    return ForensicValidationSummaryResponse(
        schema_version="9.4.0",
        overall_evaluation_status="exploratory_synthetic",
        external_evaluation_eligibility="not_evaluated_externally",
        independent_external_samples=0,
        scientific_disclosures=[
            "All recorded metrics are exploratory_synthetic (independent_external_samples = 0); wild real-world camera generalization has not yet been established.",
            "Enabling an analyzer does not imply it is externally validated; disabling an analyzer does not imply it passed validation.",
            "All experimental analyzers are strictly isolated at trust_score_impact = 0.0 and never alter trust scores.",
            "Automated corpus governance checks are a technical fail-closed gate, not legal verification.",
        ],
        phash_calibration_summary={
            "active_threshold_d": 8,
            "band_index_pigeonhole_guarantee": "100% candidate recall strictly for pairs with actual Hamming distance d <= 3.",
            "crop_10pct_strict_candidate_recall": 0.6,
            "crop_10pct_indexed_tpr": 0.3,
            "known_limitation": "Global 64-bit DCT pHash degrades sharply under geometric cropping and rotation; perceptual similarity is never proof of common origin.",
        },
        analyzers=analyzers,
    )
