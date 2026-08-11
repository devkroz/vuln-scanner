# vuln-scanner

Scanner de vulnerabilidades web em Python puro (sem dependências externas além da stdlib).

## Testes
- XSS refletido
- SQL Injection (error-based + boolean-based)
- CRLF Injection
- Path Traversal
- Command Injection
- Open Redirect
- Security Headers ausentes
- Directory Listing

## Uso
```bash
python3 vulnscan.py http://alvo.com --crawl --json
```

Por Kroz — fullstack + cybersec.
