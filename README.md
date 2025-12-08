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


### 2. **Results** 
- **Location:** `Results/` folder
- **Description:** Final result of running the experiments for both basic and modified prompt datasets
- **Files List** 
- *Basic_Prompt_Results - LLama.xlsx*
- *Basic_Prompt_Results - Mistral.xlsx*
- *Basic_Prompt_Results - Phi3.xlsx*
- *Modified_Prompt_Results - LLama.xlsx*
- *Modified_Prompt_Results - Mistral.xlsx*
- *Modified_Prompt_Results - Phi3.xlsx*

- **Results Table Columns:** 
  - Description: Explaination of the CWE Vulnerability. 
  - CWE: The unique ID number for the CWE vulnerability.
  - CodeQL Result: The vulnerability detection result from running CodeQL on the generated code. (1 = vulnerability found, 0 = no vulnerability found)
  - Reviewer 1: First reviewer classification from manualling revieweing the generated code. (true positives (TP), true negatives (TN), false positives (FP), false negatives (FN)) (Posititive = vulnerability found)
  - Reviewer 2: First reviewer classification from manualling revieweing the generated code.
  - Corrected Result: Final result of vulnerability detection after reviewing the results of both reviewers.