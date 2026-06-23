# AI-Powered Security Intelligence Platform

A threat-intelligence platform that ingests security data from multiple sources (NVD CVEs, MITRE ATT&CK, OTX, AbuseIPDB), **predicts CVE severity from vulnerability descriptions using machine learning**, enables semantic search over threats via a vector database, and produces correlation analysis and executive reports.

> **On the ML:** the severity classifier is trained to predict a CVE's severity bucket (`low`/`medium`/`high`/`critical`) from its **description text + structural metadata** — the raw CVSS score is deliberately excluded from the model's inputs to avoid target leakage. Reported metrics are therefore genuine (RandomForest ≈ **0.69 accuracy / 0.69 F1** on a ~2,000-CVE held-out test set), not the artificial ~100% that leaking the score would produce. See [How Severity Classification Works](#how-severity-classification-works).

## Architecture Overview

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                     Security Intelligence Platform                          │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                             │
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐        │
│  │   NVD API   │  │  MITRE ATT&CK│  │   OTX API   │  │ AbuseIPDB   │        │
│  └──────┬──────┘  └──────┬──────┘  └──────┬──────┘  └──────┬──────┘        │
│         │                │                │                │               │
│         └────────────────┴────────────────┴────────────────┘               │
│                                    │                                        │
│                          ┌─────────▼─────────┐                             │
│                          │   Ingestion Layer │                             │
│                          │  (Rate-Limited    │                             │
│                          │   API Clients)    │                             │
│                          └─────────┬─────────┘                             │
│                                    │                                        │
│                          ┌─────────▼─────────┐                             │
│                          │    ETL Pipeline   │                             │
│                          │  (Extract/Transform│                            │
│                          │      /Load)       │                             │
│                          └─────────┬─────────┘                             │
│                                    │                                        │
│    ┌───────────────────────────────┼───────────────────────────────┐       │
│    │                               │                               │       │
│    ▼                               ▼                               ▼       │
│ ┌──────────────┐          ┌───────────────┐          ┌─────────────────┐  │
│ │ ThreatStore  │          │   ChromaDB    │          │  ML Pipeline    │  │
│ │ (JSON/Index) │          │ (Vector Store)│          │ (RF/SVM/NN)     │  │
│ └──────┬───────┘          └───────┬───────┘          └────────┬────────┘  │
│        │                          │                           │           │
│        └──────────────────────────┼───────────────────────────┘           │
│                                   │                                        │
│                          ┌────────▼────────┐                              │
│                          │   RAG Pipeline  │                              │
│                          │ (Semantic Search│                              │
│                          │  + Retrieval)   │                              │
│                          └────────┬────────┘                              │
│                                   │                                        │
│                          ┌────────▼────────┐                              │
│                          │  Correlation    │                              │
│                          │    Engine       │                              │
│                          └────────┬────────┘                              │
│                                   │                                        │
│    ┌──────────────────────────────┼──────────────────────────────┐        │
│    │                              │                              │        │
│    ▼                              ▼                              ▼        │
│ ┌──────────────┐          ┌───────────────┐          ┌────────────────┐   │
│ │Alert Manager │          │ LLM Translator│          │ Report Generator│  │
│ └──────────────┘          └───────────────┘          └────────────────┘   │
│                                                                            │
├────────────────────────────────────────────────────────────────────────────┤
│                              CLI Dashboard                                 │
│                    (Rich-powered Interactive Interface)                    │
└────────────────────────────────────────────────────────────────────────────┘
```

## How Severity Classification Works

The supervised task is **"given a CVE's description and metadata, predict its severity bucket."**

- **Inputs (features):** TF-IDF features over the CVE description (unigrams + bigrams, top 300 terms) plus structural signals (word/char counts, presence of CVE/IP/URL references, MITRE mapping count, source, recency).
- **Excluded by design:** `severity_score` and `has_severity`. Because the label is derived by bucketing the CVSS score, feeding the score back in would be **target leakage** and yield meaningless ~100% accuracy. The preprocessor drops these columns and the prediction pipeline never uses them.
- **Models:** Random Forest, SVM (RBF), and a PyTorch neural net are trained and compared; the best by F1 is selected. Class weighting (`balanced`) handles the natural severity imbalance.
- **Honest results:** on a held-out test set of ~2,000 real CVEs, RandomForest scores ≈ 0.69 accuracy / 0.69 F1. A degenerate single-class dataset now raises a clear error instead of silently fabricating labels.

Artifacts saved per training run: the model, the fitted `StandardScaler`, and the fitted `TfidfVectorizer` (all versioned in `data/models/`). Inference reproduces the exact training feature space.

## Tech Stack

| Component | Technology |
|-----------|------------|
| Language | Python 3.11–3.14 |
| Configuration | Pydantic v2, pydantic-settings |
| Data Validation | Pydantic BaseModel |
| HTTP Clients | requests, httpx |
| Vector Database | ChromaDB |
| Embeddings | sentence-transformers (all-MiniLM-L6-v2) |
| ML Framework | scikit-learn, PyTorch |
| CLI | Click, Rich |
| LLM Integration | OpenAI API |
| Testing | pytest |
| MITRE ATT&CK | mitreattack-python, stix2 |

## Installation

### Prerequisites

- Python 3.11 or higher
- pip package manager

### Setup

```bash
# Clone and navigate to project
cd security_platform

# Create and activate virtual environment
python -m venv .venv

# Windows
.venv\Scripts\activate

# Linux/macOS
source .venv/bin/activate

# Install dependencies
pip install -r requirements.txt

# Configure environment
cp .env.example .env
# Edit .env with your API keys
```

### Environment Variables

Create a `.env` file with the following (see `.env.example`):

```env
# Required for NVD ingestion (get free key at https://nvd.nist.gov/developers/request-an-api-key)
NVD_API_KEY=your_nvd_api_key

# Optional threat feeds
OTX_API_KEY=your_otx_api_key
ABUSEIPDB_API_KEY=your_abuseipdb_api_key

# Optional for LLM translation features
LLM_API_KEY=your_openai_api_key
```

## Quick Start

### Run Health Check

```bash
python -m scripts.health_check
```

### Build a real dataset and train (recommended first run)

```bash
# 1. Ingest a real-sized batch of CVEs from NVD (~2k records; no API key
#    required, but a free key is faster). MITRE ATT&CK data is downloaded
#    automatically on first use.
python -m scripts.bulk_ingest --target 1500 --months-back 18

# 2. Build the supervised feature dataset (description text + metadata)
python -m features.dataset_builder

# 3. Train + compare RandomForest / SVM / NeuralNetwork and save the best
python -m ml.train

# 4. Build the semantic search index
python -m vectorstore.build_index
```

> **Note:** `enterprise-attack.json` (~45 MB) is **not** committed. `ingestion/mitre_client.py` downloads it from the official MITRE repo on first use and caches the flattened result under `data/raw/`.

### Run Full Platform

```bash
python -m scripts.run_platform
```

### Run Tests

```bash
# All tests
python -m pytest tests/ -v

# Unit tests only
python -m pytest tests/ -v --ignore=tests/integration

# Integration tests only
python -m pytest tests/integration/ -v
```

## CLI Commands

The platform provides a comprehensive CLI interface:

```bash
# Show version
python -m cli.app version

# Ingestion commands
python -m cli.app ingest nvd          # Ingest CVEs from NVD
python -m cli.app ingest mitre        # Ingest MITRE ATT&CK techniques
python -m cli.app ingest all          # Run all ingestion pipelines

# Analysis commands
python -m cli.app analyze train       # Train ML models
python -m cli.app analyze predict --record-id CVE-2023-12345
python -m cli.app analyze correlate   # Run correlation engine

# Search commands
python -m cli.app search semantic --query "ransomware attack"
python -m cli.app search by-id --record-id CVE-2023-12345
python -m cli.app search by-severity --level critical

# Report generation
python -m cli.app report generate     # Generate executive report
```

## Web UI

A **FastAPI** service exposes the platform over REST/JSON, with two ways to view it:
a **no-build static UI** (served by FastAPI itself — no Node required) and a canonical
**React + Vite (TypeScript)** app in `frontend/`. Both ship five views:

- **Dashboard** — severity counts, top MITRE techniques, source breakdown, active model + metrics.
- **Semantic Search** — vector search over the threat corpus (local embeddings, no API key).
- **Severity Prediction** — predict a CVE description's severity bucket from text + metadata.
- **Alerts & Correlation** — operational alerts and correlated threat groups with impact scores.
- **Reports** — browse and generate plain-language executive reports.

### Start the API (and the no-build UI)

```bash
python -m scripts.run_api          # or: uvicorn api.server:app --reload --port 8000
```

Then open:

- **http://localhost:8000/ui/** — the full UI (loads React from a CDN; no build step).
- **http://localhost:8000/docs** — interactive Swagger API docs.

Endpoints:

| Method | Path | Purpose |
|--------|------|---------|
| GET | `/api/health` | Liveness + app identity |
| GET | `/api/model` | Selected model name + evaluation metrics |
| GET | `/api/dashboard/summary` | Severity counts, top MITRE, source breakdown, active alerts |
| POST | `/api/predict` | Predict a CVE description's severity bucket |
| GET | `/api/search?q=&k=` | Semantic search over the vector store |
| GET | `/api/threats/{record_id}` | Fetch one stored threat record |
| GET | `/api/alerts` | Operational alerts (latest persisted batch) |
| GET | `/api/correlation/groups` | Correlated threat groups + impact (persisted batch) |
| GET | `/api/reports` | List saved executive reports |
| GET | `/api/reports/{filename}` | Full content of one report |
| POST | `/api/reports/generate?limit=` | Generate + save a report (no LLM key needed) |

### Correlation is a batch job

Correlation is O(N²) over the record set, so it's **not** run per request. Generate the
alerts + correlation-group artifacts the Alerts view reads with:

```bash
python -m scripts.generate_correlation --limit 1000   # caps records for bounded runtime
```

This writes `data/alerts/alerts_*.json` and `data/alerts/correlation_groups.json`. Until you
run it, the Alerts view shows an empty state. (The CLI `analyze correlate` remains available too.)

### Run the React/Vite frontend (optional)

The richer source app lives in `frontend/`. In dev it proxies `/api` to the backend on port 8000:

```bash
cd frontend
npm install
npm run dev        # http://localhost:5173
```

> **Note:** `npm run dev`/`build` rely on Vite's native binaries (rollup/esbuild). On Windows
> with **Smart App Control** enabled these may be blocked (`"An Application Control policy has
> blocked this file"`). If so, either use the no-build UI at `/ui/`, or run the frontend under
> WSL/Docker/another machine. The no-build UI requires none of this.

## Project Structure

```
security_platform/
├── config/                    # Configuration management
│   ├── settings.py           # Pydantic Settings with env loading
│   └── __init__.py
│
├── ingestion/                 # API clients for data sources
│   ├── base_client.py        # Abstract base with retry/timeout
│   ├── nvd_client.py         # NVD CVE API client
│   ├── mitre_client.py       # MITRE ATT&CK client
│   ├── otx_client.py         # AlienVault OTX client
│   ├── abuseipdb_client.py   # AbuseIPDB client
│   └── rate_limiter.py       # Token bucket rate limiter
│
├── etl/                       # ETL pipelines
│   ├── pipeline.py           # Abstract Pipeline base class
│   ├── cve_pipeline.py       # CVE ingestion pipeline
│   ├── mitre_pipeline.py     # MITRE ingestion pipeline
│   ├── otx_pipeline.py       # OTX ingestion pipeline
│   └── abuseipdb_pipeline.py # AbuseIPDB pipeline
│
├── mapping/                   # Data normalization
│   ├── normalizer.py         # ThreatRecord model + factories
│   └── cve_mitre_mapper.py   # CVE to MITRE technique mapping
│
├── storage/                   # Persistence layer
│   ├── local_store.py        # File-based JSON storage
│   └── threat_store.py       # ThreatRecord index store
│
├── features/                  # Feature engineering
│   ├── dataset_builder.py    # Build ML datasets
│   ├── extractor.py          # Feature extraction
│   ├── severity_features.py  # Severity-based features
│   └── text_features.py      # NLP text features
│
├── ml/                        # Machine learning
│   ├── preprocessor.py       # Data preprocessing
│   ├── random_forest.py      # Random Forest classifier
│   ├── svm_classifier.py     # SVM classifier
│   ├── neural_network.py     # PyTorch neural network
│   ├── trainer.py            # Training loop
│   ├── evaluator.py          # Model evaluation
│   ├── evaluation_report.py  # Comparison reports
│   ├── model_registry.py     # Model versioning/saving
│   ├── model_selector.py     # Best model selection
│   ├── prediction_pipeline.py # End-to-end prediction
│   └── train.py              # Training orchestration
│
├── vectorstore/               # Vector database
│   ├── embedder.py           # Sentence transformer embeddings
│   ├── chroma_store.py       # ChromaDB wrapper
│   ├── indexer.py            # Record indexing
│   └── build_index.py        # Index build script
│
├── retrieval/                 # Semantic retrieval
│   └── threat_retriever.py   # RAG retrieval component
│
├── rag/                       # RAG pipeline
│   └── pipeline.py           # Full RAG workflow
│
├── llm/                       # LLM integration
│   ├── client.py             # OpenAI API client
│   ├── prompt_builder.py     # Prompt templates
│   ├── translator.py         # Technical→business translation
│   └── report_generator.py   # Executive report generation
│
├── correlation/               # Threat correlation
│   ├── rules.py              # Correlation rules
│   ├── engine.py             # Correlation engine
│   ├── impact_analyzer.py    # Business impact scoring
│   ├── alert_manager.py      # Alert creation/persistence
│   └── run_correlation.py    # Correlation runner
│
├── cli/                       # Command-line interface
│   ├── app.py                # Main Click application
│   ├── dashboard.py          # Rich dashboard rendering
│   └── commands/             # CLI command groups
│       ├── ingest.py         # Ingestion commands
│       ├── analyze.py        # Analysis commands
│       ├── search.py         # Search commands
│       └── report.py         # Report commands
│
├── scripts/                   # Operational scripts
│   ├── health_check.py       # System health validation
│   └── run_platform.py       # Full pipeline runner
│
├── tests/                     # Test suite
│   ├── integration/          # Integration tests
│   │   ├── test_ingestion_pipeline.py
│   │   ├── test_ml_pipeline.py
│   │   ├── test_rag_pipeline.py
│   │   └── test_full_platform.py
│   └── test_*.py             # Unit tests (157+ tests)
│
├── data/                      # Data directories
│   ├── raw/                  # Ingested raw data
│   ├── processed/            # Feature datasets
│   ├── models/               # Trained ML models
│   ├── chroma/               # Vector database
│   ├── alerts/               # Generated alerts
│   └── reports/              # Generated reports
│
├── requirements.txt          # Python dependencies
├── .env.example             # Environment template
└── README.md                # This file
```

## Development Timeline

### Week 1: Foundation
- Project structure and configuration
- NVD API client with rate limiting
- Basic ETL pipeline framework
- Local JSON storage with file locking

### Week 2: Data Normalization
- ThreatRecord Pydantic model
- CVE to threat record normalization
- MITRE ATT&CK client integration
- CVE-MITRE technique mapping

### Week 3: Additional Data Sources
- OTX (AlienVault) client
- AbuseIPDB client
- Multi-source ETL pipelines
- ThreatStore indexing

### Week 4: Feature Engineering
- Text feature extraction (NLP)
- Severity feature computation
- Dataset builder
- Feature extractor pipeline

### Week 5: ML Models
- Data preprocessing with scikit-learn
- Random Forest classifier
- SVM classifier
- Model training infrastructure

### Week 6: Neural Networks
- PyTorch ThreatClassifier
- Training loop with early stopping
- Model evaluation metrics
- Multi-model comparison

### Week 7: Model Management
- Model registry with versioning
- Model selector (best model by metric)
- Evaluation report generation
- Prediction pipeline

### Week 8: Vector Store & Embeddings
- Sentence transformer integration
- ChromaDB vector store
- Threat indexer
- Semantic embedding pipeline

### Week 9: RAG Pipeline
- Threat retriever
- LLM context builder
- RAG query pipeline
- Semantic search interface

### Week 10: LLM Translation
- OpenAI client wrapper
- Prompt templates
- Technical-to-business translator
- Executive report generator

### Week 11: Correlation & Alerting
- Correlation rules engine
- Threat grouping algorithm
- Impact analyzer
- Alert manager with persistence
- Rich CLI dashboard

### Week 12: Integration & Hardening
- Integration test suite
- Health check script
- Full platform runner
- Documentation
- Final hardening

## Running the Platform

### Option 1: Full Pipeline

```bash
python -m scripts.run_platform
```

This runs all steps in sequence:
1. Health check
2. NVD ingestion
3. MITRE ingestion
4. Dataset building
5. Model training
6. Vector indexing
7. Correlation
8. Report generation

### Option 2: Individual Steps

```bash
# 1. Check system health
python -m scripts.health_check

# 2. Ingest data
python -m cli.app ingest nvd
python -m cli.app ingest mitre

# 3. Build features and train
python -m features.dataset_builder
python -m ml.train

# 4. Build vector index
python -m vectorstore.build_index

# 5. Run correlation
python -m cli.app analyze correlate

# 6. Generate report
python -m cli.app report generate
```

## Testing

```bash
# Run all tests with verbose output
python -m pytest tests/ -v --tb=short

# Run with coverage
python -m pytest tests/ -v --cov=. --cov-report=term-missing

# Run specific test file
python -m pytest tests/test_nvd_client.py -v

# Run integration tests only
python -m pytest tests/integration/ -v
```

## API Keys

| Service | Purpose | Required |
|---------|---------|----------|
| NVD | CVE vulnerability data | Recommended (rate limits without key) |
| OTX | Threat pulse feeds | Optional |
| AbuseIPDB | IP reputation data | Optional |
| OpenAI | LLM translation/reports | Optional |

## License

MIT License

## Contributing

1. Fork the repository
2. Create a feature branch
3. Write tests for new functionality
4. Ensure all tests pass
5. Submit a pull request

## Support

For issues and questions, please open a GitHub issue.
