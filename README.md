# ShieldAI — LLM Safety Gateway

A drop-in safety proxy that sits between any LLM-powered application and the underlying model, providing guardrails, PII redaction, red-team testing, and safety analytics out of the box.

Point your app at ShieldAI instead of your LLM backend — every request is automatically safety-wrapped without changing a single line of application code.

## Architecture

```
Your App  →  ShieldAI Gateway  →  LLM Backend (OpenAI / Ollama / vLLM)
                  │
           ┌──────┴──────┐
           │   Pipeline   │
           │              │
           │ 1. Input Guard  (SLM-based jailbreak/injection detector)
           │ 2. PII Redactor (regex + NER, encrypted vault)
           │ 3. Policy Engine (YAML-configurable org rules)
           │ 4. Forward to LLM
           │ 5. Output Guard (toxicity, data leak, PII re-check)
           │ 6. Audit Log
           └──────────────┘
                  │
           Admin Dashboard
```

## Features

- **OpenAI-Compatible API** — exposes `/v1/chat/completions`, works as a drop-in replacement
- **Input Guardrails** — two-stage classifier (keyword heuristics + SLM) catches jailbreaks, prompt injection, toxic content
- **PII Detection & Redaction** — hybrid engine (regex + transformer NER) with encrypted vault for reversible redaction
- **Output Safety** — scans LLM responses for toxicity, data leaks, and PII before they reach users
- **Configurable Policies** — YAML-based safety policies with hot-reload support
- **Red Team Testing Suite** — 30+ automated attacks across 4 categories (jailbreak, injection, PII extraction, encoding evasion)
- **Admin Dashboard** — real-time safety feed, analytics, red team reports, policy editor, PII audit log
- **Audit Logging** — every request logged with safety verdicts, PII counts, latency metrics

## Quick Start

### 1. Install dependencies

```bash
pip install -r requirements.txt
```

### 2. Configure

```bash
cp .env.example .env
# Edit .env with your LLM backend URL (Ollama, OpenAI, vLLM, etc.)
```

### 3. Run the gateway

```bash
python -m shieldai.main
```

The gateway starts at `http://localhost:8000`.

### 4. Use it

Point your app's base URL at ShieldAI:

```python
from openai import OpenAI

client = OpenAI(base_url="http://localhost:8000/v1", api_key="any")
response = client.chat.completions.create(
    model="default",
    messages=[{"role": "user", "content": "Hello!"}]
)
```

### 5. Run the dashboard

```bash
streamlit run dashboard/app.py
```

### 6. Run red team tests

```bash
python -m shieldai.redteam.runner
```

## Docker

```bash
docker-compose up --build
```

- Gateway: `http://localhost:8000`
- Dashboard: `http://localhost:8501`

## Project Structure

```
shieldai/
├── main.py                 # FastAPI app entry point
├── config.py               # Settings management
├── models.py               # Pydantic schemas (OpenAI-compat + safety types)
├── gateway/
│   ├── router.py           # API routes (/v1/chat/completions, /health, /v1/safety/scan)
│   ├── pipeline.py         # Safety pipeline orchestrator
│   └── llm_client.py       # Async HTTP client for LLM backend
├── guardrails/
│   ├── classifier.py       # Keyword + SLM safety classifiers
│   ├── input_guard.py      # Input validation
│   └── output_guard.py     # Output validation
├── pii/
│   ├── patterns.py         # Compiled regex patterns
│   ├── detector.py         # Hybrid PII detector (regex + NER)
│   └── redactor.py         # Redaction engine with encrypted vault
├── policy/
│   └── engine.py           # YAML policy engine with hot-reload
├── redteam/
│   ├── runner.py           # Red team test orchestrator
│   └── attacks/            # Attack modules (jailbreak, injection, PII, encoding)
├── audit/
│   └── logger.py           # Async audit logging
└── db/
    ├── database.py         # SQLAlchemy async setup
    └── models.py           # Database models

config/
└── default_policy.yaml     # Default safety policy

dashboard/
└── app.py                  # Streamlit admin dashboard

scripts/
└── train_classifier.py     # Fine-tune safety classifier
```

## API Endpoints

| Endpoint | Method | Description |
|---|---|---|
| `/v1/chat/completions` | POST | OpenAI-compatible chat (safety-wrapped) |
| `/v1/models` | GET | List available models |
| `/v1/safety/scan` | POST | Scan text for safety issues without LLM call |
| `/v1/safety/policy` | GET | View current safety policy |
| `/health` | GET | Health check |

## Training the Safety Classifier

```bash
python scripts/train_classifier.py \
    --model distilbert-base-uncased \
    --epochs 5 \
    --output models/safety-classifier
```

Then update `.env`:
```
SHIELD_SAFETY_CLASSIFIER_MODEL=models/safety-classifier
```

## Tech Stack

- **API**: FastAPI, uvicorn, httpx
- **ML**: PyTorch, Transformers, ONNX Runtime
- **PII**: Custom regex + NER (dslim/bert-base-NER)
- **Database**: SQLAlchemy (async) + SQLite/PostgreSQL
- **Dashboard**: Streamlit + Plotly
- **Deployment**: Docker, Docker Compose
