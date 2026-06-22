#!/usr/bin/env bash
# CyberGuard Enterprise — One-command installer (Linux / macOS)
set -e

echo "🛡️  CyberGuard Enterprise — Installer"
echo "======================================"

# 1. Check prerequisites
command -v docker >/dev/null 2>&1 || { echo "❌ Docker is required. Install from https://docs.docker.com/get-docker/"; exit 1; }
command -v docker compose >/dev/null 2>&1 || command -v docker-compose >/dev/null 2>&1 || { echo "❌ Docker Compose is required."; exit 1; }

# 2. Generate .env if missing
if [ ! -f .env ]; then
    echo "📝 Generating .env with secure random secrets..."
    cp .env.example .env
    SECRET_KEY=$(openssl rand -hex 64)
    JWT_SECRET=$(openssl rand -hex 64)
    PG_PASS=$(openssl rand -hex 24)
    REDIS_PASS=$(openssl rand -hex 24)
    MQ_PASS=$(openssl rand -hex 24)

    # Cross-platform sed (works on both GNU and BSD sed)
    sedi() { if [[ "$OSTYPE" == "darwin"* ]]; then sed -i '' "$1" "$2"; else sed -i "$1" "$2"; fi; }

    sedi "s|SECRET_KEY=.*|SECRET_KEY=${SECRET_KEY}|"           .env
    sedi "s|JWT_SECRET=.*|JWT_SECRET=${JWT_SECRET}|"           .env
    sedi "s|POSTGRES_PASSWORD=.*|POSTGRES_PASSWORD=${PG_PASS}|" .env
    sedi "s|REDIS_PASSWORD=.*|REDIS_PASSWORD=${REDIS_PASS}|"    .env
    sedi "s|RABBITMQ_PASS=.*|RABBITMQ_PASS=${MQ_PASS}|"         .env

    # The connection-string vars below embed their own CHANGE_ME placeholder
    # separately from the bare password vars above — update those too, or the
    # app will try to authenticate with the literal string "CHANGE_ME".
    sedi "s|^DATABASE_URL=.*|DATABASE_URL=postgresql+asyncpg://cyberguard:${PG_PASS}@postgres:5432/cyberguard|"           .env
    sedi "s|^DATABASE_URL_SYNC=.*|DATABASE_URL_SYNC=postgresql://cyberguard:${PG_PASS}@postgres:5432/cyberguard|"         .env
    sedi "s|^REDIS_URL=.*|REDIS_URL=redis://:${REDIS_PASS}@redis:6379/0|"                                                .env
    sedi "s|^RABBITMQ_URL=.*|RABBITMQ_URL=amqp://cyberguard:${MQ_PASS}@rabbitmq:5672/|"                                  .env

    echo "✅ .env created with random secrets."
    echo "⚠️  IMPORTANT: Edit .env now to add your SMTP, Stripe, and OpenAI keys."
    echo "   Press Enter to continue once done, or Ctrl+C to edit first."
    read -r
else
    echo "✅ .env already exists, skipping generation."
fi

# 3. Build and start
echo "🐳 Building containers (this may take a few minutes)..."
docker compose build

echo "🚀 Starting services..."
docker compose up -d postgres redis rabbitmq
echo "⏳ Waiting for database to be ready..."
sleep 10

# 4. Run migrations
echo "🗄️  Running database migrations..."
docker compose run --rm api alembic upgrade head

# 5. Start everything else
docker compose up -d

echo ""
echo "✅ CyberGuard Enterprise is running!"
echo "======================================"
echo "  Frontend:  http://localhost:3000"
echo "  API:       http://localhost:8000"
echo "  API Docs:  http://localhost:8000/api/docs"
echo "  RabbitMQ:  http://localhost:15672"
echo ""
echo "  Create your first account at http://localhost:3000/register"
echo ""
echo "  View logs:    docker compose logs -f"
echo "  Stop:         docker compose down"
echo "  Stop + wipe:  docker compose down -v"
