# Securing LLM Code Generation: Leveraging Prompt Engineering to Mitigate Vulnerabilities Across Models and Languages

This repository contains the necessary files for the research titled **"Securing LLM Code Generation: Leveraging Prompt Engineering to Mitigate Vulnerabilities Across Models and Languages"**.

## Abstract

This repository contains the prompt dataset from LLMSecEval-Prompts_dataset and CodeQL evaluation queries.

This repository includes two main components essential for reproducing and extending our research:

### 1. **Prompt Dataset** 
- **File:** `LLMSecEval-Prompts_dataset.csv`
- **Description:** Comprehensive dataset containing the prompts used in our security evaluation study
- **Purpose:** Enables reproduction of experiments and comparison of LLM security performance across different models and languages

### 2. **CodeQL Evaluation Queries** 
- **Location:** `Queries/` folder
- **Description:** Complete collection of CodeQL security queries used to evaluate LLM-generated code for vulnerabilities
- **Languages Covered:** C, Go, JavaScript, and Python
- **Query Categories:** 
  - Top 25 critical security vulnerabilities
  - Extended security checks
  - CWE-mapped vulnerability detection
