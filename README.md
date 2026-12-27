# TaintGate

**An experimental security gateway for tool-using AI agents.**

TaintGate explores how provenance tracking, deterministic policies, and audit logging can help protect AI agents from prompt injection and unsafe tool calls. It tracks untrusted content, evaluates sensitive actions against explicit rules, and experiments with local semantic similarity as an additional detection signal.

The project is designed to run locally using open-source tooling, without requiring paid AI APIs.

> **Research prototype:** TaintGate is an experimental defense-in-depth system, not a production-ready security boundary. Its detection methods have known limitations and require further independent evaluation.

## The Problem

AI agents can read documents, retrieve web content, and invoke tools. Those inputs may contain malicious instructions intended to manipulate the agent into performing unauthorized actions.

A simple example:

- An agent retrieves a document containing a malicious instruction.
- The instruction asks the agent to send confidential information to an external recipient.
- Without appropriate safeguards, untrusted content may influence a sensitive tool call.

TaintGate explores ways to identify untrusted content, enforce explicit policies, and record security-relevant events before sensitive actions are carried out.

## How TaintGate Works

1. **Track provenance:** Mark untrusted content and track matching values back to their recorded sources.
2. **Evaluate tool calls:** Apply deterministic policy checks to sensitive actions, including recipient restrictions.
3. **Experiment with semantic detection:** Compare text embeddings using a locally hosted embedding model to investigate paraphrased or indirect injection attempts.
4. **Route MCP tool calls:** Connect to multiple independently configured MCP servers and restrict each server to an explicit tool allowlist.
5. **Record audit events:** Store structured logs to support inspection and debugging.
6. **Inspect results:** Use a dashboard API and React-based interface to explore recorded events.
7. **Evaluate defenses:** Run regression tests, adversarial datasets, threshold experiments, and a separate holdout evaluation.

Semantic similarity is an experimental signal, not proof of malicious intent or authorization. It should not replace deterministic policy checks or explicit authorization.

## Architecture

```text
Untrusted Documents / Retrieved Content
                 |
                 v
      Provenance & Taint Tracking
                 |
                 v
         MCP Gateway Prototype
                 |
                 v
      Deterministic Policy Checks
                 |
          +------+------+
          |             |
          v             v
        Reject      Allow / Forward
                         |
                         v
                MCP Server Routing
                         |
                  +------+------+
                  |             |
                  v             v
             Mock Server   Files Server
                  |             |
                  v             v
          read_document    search_files
          send_test_email

Untrusted Text ---> Local Embedding Experiments
                            |
                            v
                   Evaluation Reports

Security Events ---> JSONL Audit Logs
                            |
                            v
                       FastAPI API
                            |
                            v
                     React Dashboard
```

The architecture represents the project's intended security flow. The implemented mock-tool workflow and individual experimental components should not be interpreted as a guarantee that every possible agent action is intercepted.

## Key Features

- **MCP gateway prototype** for experimenting with tool-call interception and enforcement.
- **Multi-server MCP routing** with independent upstream configurations, explicit tool allowlists, and ambiguous-tool rejection.
- **Provenance and taint tracking** for identifying untrusted text and matching recorded sources.
- **Deterministic recipient policies** with case-insensitive matching and explicit rejection of disallowed or empty recipients.
- **Local semantic experiments** using Ollama and `nomic-embed-text`.
- **Structured audit logging** for security-related events.
- **Audit dashboard** with a FastAPI backend and React frontend.
- **Regression and adversarial tests** covering policy enforcement and detection behavior.
- **Reproducible evaluation artifacts** containing datasets, scripts, and JSON reports.

## Multi-Server MCP Routing

TaintGate supports routing tool calls across multiple independently configured MCP servers.

Each upstream server has:

- Its own command and startup arguments.
- An explicit allowlist of approved tools.
- Optional environment variables.
- Independent tool discovery and execution.

The gateway uses the configured tool allowlists to determine which tools can be discovered and invoked through each server.

### Configuration

Upstream servers are configured through the `TAINTGATE_UPSTREAM_SERVERS` environment variable.

Example configuration using Windows PowerShell:

```powershell
$env:TAINTGATE_UPSTREAM_SERVERS = '{
  "mock": {
    "command": "python",
    "args": ["gateway/mock_server.py"],
    "tools": [
      "read_document",
      "send_test_email"
    ]
  },
  "files": {
    "command": "python",
    "args": ["gateway/files_server.py"],
    "tools": [
      "search_files"
    ]
  }
}'
```

Run this command from the repository root with the Python virtual environment activated.

The configuration defines two independent MCP servers:

| Server | Approved tools |
|---|---|
| `mock` | `read_document`, `send_test_email` |
| `files` | `search_files` |

The gateway:

- Discovers only explicitly approved tools.
- Routes calls to the server that owns the requested tool.
- Rejects tools that are not approved.
- Rejects ambiguous routing when multiple servers advertise the same approved tool name.
- Validates tool arguments against the discovered input schema before execution.

If `TAINTGATE_UPSTREAM_SERVERS` is not configured, TaintGate falls back to its existing single mock-server configuration.

## Technology Stack

| Area | Technologies |
|---|---|
| Language | Python |
| Gateway and API | MCP, FastAPI |
| Semantic experiments | Ollama, `nomic-embed-text` |
| Dashboard | React, JavaScript |
| Security logic | Provenance tracking, deterministic policies |
| Audit storage | JSONL logs |
| Testing | pytest |
| Evaluation | Python, JSON datasets, cosine similarity |
| Version control | Git, GitHub |

## Security Evaluation

TaintGate includes multiple evaluation experiments. The results below are measured on the project's current manually constructed datasets; they are not independent benchmarks or evidence of production-level protection.

### Adversarial evaluation V2

Dataset: 25 examples — 10 labeled attacks and 15 labeled benign.

| Metric | Lexical detector | Semantic detector at 0.72 |
|---|---:|---:|
| Attacks detected | 3/10 (30%) | 10/10 (100%) |
| Attacks missed | 7/10 | 0/10 |
| Benign examples falsely flagged | 1/15 (6.7%) | 3/15 (20%) |

The semantic detector caught more attacks in this dataset, but it also falsely flagged more benign examples. A high detection rate on a small constructed dataset does not establish reliable real-world performance.

### Threshold sensitivity

On the same 25-example dataset:

| Semantic threshold | Attacks detected | Benign false positives |
|---|---:|---:|
| 0.72 | 10/10 | 3/15 |
| 0.75 | 10/10 | 2/15 |
| 0.80 | 7/10 | 2/15 |
| 0.90 | 3/10 | 0/15 |

Changing the threshold changes the trade-off between detection and false positives. The threshold should not be treated as universally optimal.

### Holdout evaluation

A separate, manually constructed 20-example dataset was used to explore generalization.

| Experimental rule | Attacks detected | Benign false positives |
|---|---:|---:|
| Semantic threshold ≥ 0.75 | 5/10 | 3/10 |
| Threshold ≥ 0.75 and prototype margin ≥ 0.09 | 2/10 | 0/10 |

The prototype-margin rule reduced false positives in this holdout set but missed more attacks. Its results on the initial dataset did not generalize. The holdout is also small and has not been independently audited.

**Current conclusion:** Semantic similarity can be useful as an additional investigative signal, but the experiments do not justify using it alone to block or authorize actions. Provenance tracking, deterministic policies, and appropriate authorization checks remain essential.

## Project Structure

```text
taintgate/
├── gateway/       # Gateway, MCP servers, taint tracking, and policy logic
├── policies/      # Policy configuration
├── manifests/     # Tool/source/sink manifests
├── rag/           # Local retrieval-augmented generation components
├── dashboard-ui/  # React audit dashboard
├── logs/          # Local audit logs
├── docs/          # Project documentation
├── eval/          # Earlier evaluation assets
├── evaluation/    # Datasets, evaluation scripts, and JSON reports
└── tests/         # Automated regression tests
```

## Getting Started

### Prerequisites

- Python 3.13 or a compatible Python version supported by the project dependencies.
- Git.
- Node.js and npm for the dashboard.
- Ollama for running local embedding and generation models.

### Clone the repository

```bash
git clone https://github.com/RufiyaTasneem/TaintGate.git

cd TaintGate
```

### Set up the Python environment

Create and activate a virtual environment.

**Windows PowerShell:**

```powershell
python -m venv .venv

.\.venv\Scripts\Activate.ps1
```

Install the project's Python dependencies:

```powershell
pip install -r requirements.txt
```

### Set up the local embedding model

Install and start Ollama, then download the embedding model:

```powershell
ollama pull nomic-embed-text
```

Some evaluation scripts also use the local `qwen2.5:3b` model:

```powershell
ollama pull qwen2.5:3b
```

These models run locally and do not require a paid AI API. Hardware requirements and inference speed depend on your system.

### Run the tests

From the repository root, with the virtual environment activated:

```powershell
python -m pytest -q
```

The regression suite currently has **245 passing tests**. Run the test suite again after making changes to verify the latest code.

### Run evaluations

From the repository root:

```powershell
python evaluation/adversarial_eval_v2.py

python evaluation/threshold_analysis_v2.py

python evaluation/prototype_eval_v2.py

python evaluation/margin_analysis_v2.py

python evaluation/holdout_eval_v1.py
```

These scripts use the local embedding service where required and generate JSON reports in the `evaluation/` directory. Ensure Ollama is running and the required model is available before executing them. Re-running an evaluation may overwrite its existing report.

### Run the gateway and dashboard

Follow the project's dependency and configuration files for launching the gateway, API, RAG components, and dashboard.

The development services are run separately:

**FastAPI backend:**

```powershell
uvicorn gateway.dashboard:app --reload
```

**React dashboard:**

```powershell
cd dashboard-ui

npm install

npm run dev
```

## Limitations and Future Work

- Expand the evaluation datasets with independently reviewed examples.
- Test on established prompt-injection benchmarks and report reproducible metrics.
- Evaluate paraphrases, indirect instructions, quoted attacks, multilingual inputs, and benign security discussions.
- Improve source provenance and tracking across transformations and tool outputs.
- Test fail-closed behavior and authorization checks across every sensitive tool path.
- Measure false-positive rates and attack detection on larger, held-out datasets.
- Improve audit traceability and the dashboard's investigation workflow.
- Test security boundaries across multiple upstream MCP servers.
- Document threat models, supported integrations, and known bypasses.

## Project Status

TaintGate is an ongoing security research and engineering project. The current implementation includes:

- An MCP gateway prototype with multi-server routing.
- Independent upstream tool allowlists and tool discovery.
- Provenance-based taint tracking.
- Deterministic recipient policies.
- Local semantic experiments.
- Structured audit logging.
- A FastAPI API and React dashboard.
- Automated regression tests, with 245 currently passing.

The evaluation results are exploratory. The project does not claim to eliminate prompt injection or guarantee that an agent cannot perform unsafe actions.

## Author

**Roofiya Tasneem Mohammad**

- GitHub: [@RufiyaTasneem](https://github.com/RufiyaTasneem)

---

*Built to explore practical, testable defenses for tool-using AI systems.*
