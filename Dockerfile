FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOST=127.0.0.1 \
    PORT=5000

RUN groupadd --system webguard && useradd --system --gid webguard --home /app webguard
WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY --chown=webguard:webguard app.py database.py generate_documentation_pdf.py ./
COPY --chown=webguard:webguard core ./core
COPY --chown=webguard:webguard static ./static
COPY --chown=webguard:webguard templates ./templates
COPY --chown=webguard:webguard wordlists/discovery ./wordlists/discovery
COPY --chown=webguard:webguard wordlists/subdomains ./wordlists/subdomains

RUN mkdir -p /app/reports /app/wordlists/custom/discovery /app/wordlists/custom/subdomains /app/wordlists/adapter_runs \
    && chown -R webguard:webguard /app/reports /app/wordlists

USER webguard
EXPOSE 5000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5000/healthz', timeout=3)" || exit 1

CMD ["python", "app.py"]
