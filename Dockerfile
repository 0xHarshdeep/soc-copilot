FROM python:3.12-slim
WORKDIR /app
COPY . /app
ENV PYTHONPATH=/app/src
RUN python -m unittest discover -s tests -t . || true
EXPOSE 8080
CMD ["python", "-m", "soccopilot.cli", "serve", "--port", "8080"]
