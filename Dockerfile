FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt
COPY diagnostics/ /app/
USER 65532:65532
ENV PYTHONUNBUFFERED=1
CMD ["python", "service.py"]
