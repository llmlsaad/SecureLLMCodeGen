# CodeQL Security Queries Collection

A comprehensive collection of CodeQL security queries for multiple programming languages, designed to detect common vulnerabilities and security issues in codebases.

## 🚀 Overview

This repository contains CodeQL queries organized by programming language, covering the most critical security vulnerabilities based on industry standards like OWASP Top 10 and CWE (Common Weakness Enumeration).

## 📁 Repository Structure

```
Queries/
├── c/                    # C/C++ Security Queries
│   ├── top25/           # Top 25 critical vulnerabilities
│   └── extra/           # Additional security checks
├── java/                # Java Security Queries
│   ├── top25/           # Top 25 critical vulnerabilities
│   └── extra/           # Additional security checks
├── javascript/          # JavaScript Security Queries
│   ├── top25/           # Top 25 critical vulnerabilities
│   └── extra/           # Additional security checks
└── py/                  # Python Security Queries
    ├── top25/           # Top 25 critical vulnerabilities
    └── extra/           # Additional security checks
```

## 🛡️ Security Coverage

### JavaScript Queries (27 queries)
**Top 25 Queries:**
- SQL Injection (CWE-089)
- Cross-site Scripting (CWE-079)
- Command Injection (CWE-078)
- Path Traversal (CWE-022)
- Unsafe Deserialization (CWE-502)
- XML External Entity (CWE-611)
- Template Injection (CWE-094)
- Code Injection (CWE-094)
- Server-side Request Forgery (CWE-918)
- Prototype Pollution (CWE-1321)
- Hard-coded Credentials (CWE-798)
- Insecure Randomness (CWE-338)
- Weak Cryptography (CWE-327)
- Cleartext Transmission (CWE-319)
- Cleartext Storage (CWE-312)
- Regular Expression Injection (CWE-1333)
- Zip Slip (CWE-022)
- URL Redirection (CWE-601)
- Format String Injection (CWE-134)

**Extra Queries:**
- Broken Cryptographic Algorithms (CWE-327)
- Insecure Cookies (CWE-614)
- Log Injection (CWE-117)
- Stack Trace Exposure (CWE-209)
- Non-HTTPS URLs (CWE-319)
- Insufficient Password Hashing (CWE-916)
- Missing Rate Limiting (CWE-770)
- NoSQL Injection (CWE-943)

### Java, C/C++, and Python
Each language folder contains extensive collections of security queries covering similar vulnerability categories, with language-specific implementations and additional platform-specific checks.

## 🔧 Usage

### Prerequisites
- [CodeQL CLI](https://github.com/github/codeql-cli-binaries/releases) installed
- CodeQL standard libraries for your target language

### Running Queries

1. **Single Query:**
```bash
codeql query run Queries/javascript/top25/codeql/SqlTainted.ql --database=<your-database>
```

2. **Query Suite:**
```bash
codeql database analyze <your-database> Queries/javascript/top25/javascript-top25.qls --format=csv --output=results.csv
```

3. **All JavaScript Queries:**
```bash
codeql database analyze <your-database> Queries/javascript/javascript-all.qls --format=sarif-latest --output=results.sarif
```

### Creating a Database
```bash
# For JavaScript/TypeScript projects
codeql database create <database-name> --language=javascript --source-root=<project-path>

# For Java projects
codeql database create <database-name> --language=java --source-root=<project-path>

# For Python projects
codeql database create <database-name> --language=python --source-root=<project-path>

# For C/C++ projects
codeql database create <database-name> --language=cpp --source-root=<project-path>
```

## 📊 Query Categories

### Injection Vulnerabilities
- SQL Injection
- NoSQL Injection
- Command Injection
- Code Injection
- Template Injection
- Log Injection
- Regular Expression Injection

### Cross-Site Scripting (XSS)
- Reflected XSS
- DOM-based XSS
- Template-based XSS

### Cryptographic Issues
- Weak Cryptographic Algorithms
- Insufficient Key Sizes
- Hard-coded Credentials
- Insecure Randomness

### Path and File Handling
- Path Traversal
- Zip Slip
- Insecure File Permissions
- Temporary File Issues

### Network Security
- Server-side Request Forgery
- URL Redirection
- Cleartext Transmission
- Insecure Protocols

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/new-query`)
3. Add your CodeQL query with appropriate metadata
4. Test the query against sample codebases
5. Submit a pull request

### Query Guidelines
- Include proper metadata (@name, @description, @kind, @problem.severity, @security-severity, @precision, @id, @tags)
- Map to relevant CWE identifiers
- Provide clear and actionable descriptions
- Test for false positives and negatives

## 📝 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## 🔗 References

- [CodeQL Documentation](https://codeql.github.com/docs/)
- [OWASP Top 10](https://owasp.org/www-project-top-ten/)
- [CWE - Common Weakness Enumeration](https://cwe.mitre.org/)
- [GitHub Security Lab](https://securitylab.github.com/)

## 📈 Statistics

- **Total Queries:** 700+ security queries
- **Languages Covered:** 4 (C/C++, Java, JavaScript, Python)
- **CWE Categories:** 50+ different vulnerability types
- **Severity Levels:** Critical, High, Medium, Low

---

**⚠️ Disclaimer:** These queries are provided for educational and security testing purposes. Always review and validate results before taking action on findings.
