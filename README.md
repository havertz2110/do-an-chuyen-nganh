# NT221-Specialized_Project-Vulnerability_Detection

## Overview
This repository is the implementation artifact for my **NT221 – Specialized Project**, focusing on **software vulnerability detection at the function level** using modern language-processing approaches.

The project is grounded in (and reuses the research direction, experimental framing, and evaluation mindset from) our published study:

> **[1]** Tran Dinh, K., et al. *“An Empirical Review of the Effectiveness of Different Language Processing Approaches in Software Code Vulnerability Detection”*. **ACIIDS 2025**, Springer (LNAI 15683), pp. 301–313. DOI: 10.1007/978-981-96-6008-7_22.

### What this repo aims to do
Following the paper’s research scope, this repo supports experiments and comparisons across:
- **Hybrid NLP + Graph models** (e.g., transformer embeddings such as RoBERTa/CodeBERT combined with graph neural networks like GAT/GGNN) for vulnerability classification.
- **LLM-based detection** using **prompt engineering** (zero-shot) to label code as **Vulnerable** or **Non-vulnerable**.
- A **comparative evaluation** of LLM approaches versus hybrid NLP+Graph approaches under a consistent setup.

### Dataset & task setting
Experiments are designed around the same practical setting emphasized in the paper:
- **Function-level binary classification** (vulnerable vs non-vulnerable)
- Evaluation on **Big-Vul**, a large real-world C/C++ vulnerability dataset linked to CVEs
- Emphasis on realistic constraints (e.g., class imbalance, applicability considerations)

## Directory and File Structure

- **/script/**  
    Contains the main source code of the project, including modules, components, and processing logic.

## Usage Instructions
1. **Install dependencies:**  
    `python -m venv venv`
    `source venv/bin/active`
    `pip install -r requirements.txt`

2. **Start the project:**  
     Use the command `python script/main.py` to launch the application.


## Note
This repo does not contain the entire codebase since my co-worker crashed his laptop and lost all of the works. These are only the remaining code of our project that I managed to store on my laptop and GG Drive. If you are working on this and find something unclear, feel free to contact me and we can complete it once again.
