# Explainable Behavioural Risk-Scoring Framework for Malicious LLM Prompts

This repository contains the implementation and experimental artefacts for an MSc Cybersecurity Individual Research Project investigating an explainable behavioural risk-scoring framework for detecting malicious prompts before they are processed by a Large Language Model.

The final artefact combines behavioural and structural prompt analysis, machine-learning classification, semantic support and an explainable three-way routing mechanism that classifies prompts as:

- Safe
- Suspicious
- Malicious

The primary final artefact is Framework V2 using the frozen Policy_709 fusion configuration.

## Repository Structure

- `src/` – reusable Python implementation modules
- `notebooks/` – project development, evaluation and robustness notebooks
- `datasets/` – datasets and prepared evaluation data used by the project
- `models/` – trained model artefacts and frozen configuration files
- `results/` – saved experimental predictions and evaluation outputs
- `external/BIPIA/` – external BIPIA benchmark repository used for the secondary context-aware experiment
- `docs/` – supporting project documentation
- `requirements.txt` – Python package requirements

## Main Implementation

The reusable implementation is contained in `src/`, including modules for:

- text normalisation
- controlled decoding
- behavioural detection
- structural detection
- feature engineering
- explainability
- Framework V1
- Framework V2

Framework V2 uses the frozen `Policy_709` configuration together with Framework V1 evidence and the Candidate B2 semantic-support model.

## Python Environment

The project was developed using Python 3.13 in a virtual environment.

To install the required Python packages:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt