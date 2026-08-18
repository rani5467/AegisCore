#!/bin/bash
# Migrate from SQLite to PostgreSQL
# Usage: sudo bash scripts/migrate_to_postgres.sh
# Prerequisites: PostgreSQL installed (apt install postgresql)

set -e

echo "[*] This script will migrate from SQLite to PostgreSQL."
echo "    Requires sudo access to manage PostgreSQL."
echo ""

if [ "$EUID" -ne 0 ]; then
    echo "Please run with sudo: sudo bash $0"
    exit 1
fi

PROJECT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$PROJECT_DIR"

# 1. Start PostgreSQL
echo "[*] Starting PostgreSQL..."
systemctl start postgresql 2>/dev/null || pg_ctlcluster 16 main start 2>/dev/null || service postgresql start

# 2. Create user and database (try multiple methods)
echo "[*] Creating PostgreSQL user and database..."
PGCREATE="psql -c"
PGCMD="CREATE USER cyberai WITH PASSWORD 'cyberai'"
DBNAME="cyberai"
# Method 1: via sudo -u (works on most systems)
sudo -u postgres psql -c "$PGCMD" 2>/dev/null || \
su -s /bin/bash -c "psql -c \"$PGCMD\"" postgres 2>/dev/null || \
su - postgres -c "psql -c \"$PGCMD\"" 2>/dev/null || \
echo "  Note: Could not create user (may already exist)"
sudo -u postgres psql -c "CREATE DATABASE $DBNAME OWNER cyberai" 2>/dev/null || \
su -s /bin/bash -c "psql -c \"CREATE DATABASE $DBNAME OWNER cyberai\"" postgres 2>/dev/null || \
su - postgres -c "psql -c \"CREATE DATABASE $DBNAME OWNER cyberai\"" 2>/dev/null || \
echo "  FAILED: Could not create database. Try manually: sudo -u postgres createdb -O cyberai cyberai"

# 3. Update .env to PostgreSQL (keeping SQLite as backup)
echo "[*] Updating .env..."
cp .env .env.sqlite.backup
sed -i 's|^DATABASE_URL=sqlite://.*|# DATABASE_URL=sqlite:///sqlite_fallback|' .env
sed -i 's|^# DATABASE_URL=postgresql|DATABASE_URL=postgresql|' .env
# Ensure exactly one uncommented DATABASE_URL
grep -q "^DATABASE_URL=postgresql" .env || echo "DATABASE_URL=postgresql://cyberai:cyberai@localhost:5432/cyberai" >> .env

# 4. Install psycopg2 and run migrations
echo "[*] Running Alembic migrations..."
cd backend
pip3 install psycopg2-binary --break-system-packages -q 2>/dev/null || pip3 install psycopg2-binary -q
python3 -m alembic upgrade head
cd "$PROJECT_DIR"

# 5. Seed admin user
echo "[*] Seeding admin user..."
python3 seed_admin.py "${ADMIN_PASSWORD:-admin123}"

echo ""
echo "[✓] Migration complete!"
echo "    Database: PostgreSQL (cyberai@localhost:5432/cyberai)"
echo "    Backup:   .env.sqlite.backup"
echo "    Restart:  cd backend && python run.py"
