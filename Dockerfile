FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
RUN useradd -m appuser && chown appuser /app
COPY --chown=appuser . .
USER appuser
CMD ["sh", "-c", "[ -f library.db ] || python init_db.py; exec flask --app app run --host=0.0.0.0 --port=5000"]
