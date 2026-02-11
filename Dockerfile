FROM python:3.11-slim

WORKDIR /app

# Install build deps
RUN pip install --no-cache-dir --upgrade pip

# Copy project files
COPY pyproject.toml .
COPY src/ src/
COPY config/ config/

# Install the package
RUN pip install --no-cache-dir .

# Create data directory for SQLite
RUN mkdir -p /app/data

# Default command: run the polling loop
ENTRYPOINT ["alert-engine"]
CMD ["run", "--config", "config/"]
