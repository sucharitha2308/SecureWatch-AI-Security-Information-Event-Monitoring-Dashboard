# SecureWatch AI — Deployment Guide

## Option 1: Local Development (Docker Compose)

### Prerequisites
- Docker Desktop 4.0+
- Git

### Steps

```bash
# 1. Clone repository
git clone https://github.com/yourusername/securewatch-ai.git
cd securewatch-ai

# 2. Copy environment files
cp backend/.env.example backend/.env
cp frontend/.env.example frontend/.env

# 3. Edit backend/.env — set a strong SECRET_KEY
# SECRET_KEY=<generate with: python -c "import secrets; print(secrets.token_hex(32))">

# 4. Start all services
docker compose up -d

# 5. View logs
docker compose logs -f

# 6. Access
# Frontend:  http://localhost:3000
# Backend:   http://localhost:8000
# API Docs:  http://localhost:8000/api/v1/docs
# MongoDB:   mongodb://localhost:27017
```

---

## Option 2: Manual Local Setup

### Backend

```bash
cd backend

# Python 3.11+ required
python -m venv venv

# Windows:
venv\Scripts\activate
# macOS/Linux:
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt

# Create .env from example
cp .env.example .env

# Generate a secure secret key
python -c "import secrets; print(secrets.token_hex(32))"
# Paste result into .env SECRET_KEY=

# Start MongoDB locally
# macOS:   brew services start mongodb-community
# Ubuntu:  sudo systemctl start mongod
# Windows: net start MongoDB

# Run development server
python run.py
# OR with uvicorn directly:
uvicorn app.main:app --reload --port 8000
```

### Frontend

```bash
cd frontend

# Node.js 18+ required
npm install

# Copy and configure
cp .env.example .env
# Edit .env: VITE_API_URL=http://localhost:8000/api/v1

# Development server
npm run dev

# Production build
npm run build
npm run preview
```

---

## Option 3: Production Deployment

### Backend on Render

1. **Create account** at [render.com](https://render.com)

2. **New Web Service** → Connect your GitHub repo

3. **Configure service:**
   ```
   Name:           securewatch-ai-backend
   Environment:    Python 3
   Build Command:  pip install -r requirements.txt
   Start Command:  uvicorn app.main:app --host 0.0.0.0 --port $PORT
   Root Directory: backend
   ```

4. **Environment Variables** (in Render dashboard):
   ```
   MONGODB_URL          = mongodb+srv://user:pass@cluster.mongodb.net/securewatch_ai
   SECRET_KEY           = <32+ char random string>
   APP_ENV              = production
   DEBUG                = false
   ALLOWED_ORIGINS      = https://your-frontend.vercel.app
   ADMIN_EMAIL          = admin@yourdomain.com
   ADMIN_PASSWORD       = <strong password>
   ```

5. Deploy — note the URL (e.g. `https://securewatch-backend.onrender.com`)

---

### Frontend on Vercel

1. **Create account** at [vercel.com](https://vercel.com)

2. **Import project** from GitHub

3. **Configure build:**
   ```
   Framework:        Vite
   Root Directory:   frontend
   Build Command:    npm run build
   Output Directory: dist
   ```

4. **Environment Variables:**
   ```
   VITE_API_URL = https://securewatch-backend.onrender.com/api/v1
   ```

5. Deploy → live at `https://your-app.vercel.app`

---

### MongoDB Atlas (Cloud Database)

1. Create account at [cloud.mongodb.com](https://cloud.mongodb.com)

2. **Create a free M0 cluster** (512MB — sufficient for demo)

3. **Database Access** → Add user with read/write permissions

4. **Network Access** → Add IP `0.0.0.0/0` (for Render) or specific IP

5. **Connect** → "Connect your application" → copy connection string:
   ```
   mongodb+srv://<username>:<password>@cluster0.xxxxx.mongodb.net/securewatch_ai?retryWrites=true&w=majority
   ```

6. Paste into `MONGODB_URL` in your backend environment

---

## Option 4: Self-Hosted VPS (Ubuntu)

```bash
# 1. System update
sudo apt update && sudo apt upgrade -y
sudo apt install -y git python3.11 python3.11-venv nodejs npm nginx certbot

# 2. Install MongoDB 7.0
curl -fsSL https://www.mongodb.org/static/pgp/server-7.0.asc | sudo gpg --dearmor -o /etc/apt/keyrings/mongodb-server-7.0.gpg
echo "deb [ arch=amd64,arm64 signed-by=/etc/apt/keyrings/mongodb-server-7.0.gpg ] https://repo.mongodb.org/apt/ubuntu jammy/mongodb-org/7.0 multiverse" | sudo tee /etc/apt/sources.list.d/mongodb-org-7.0.list
sudo apt update && sudo apt install -y mongodb-org
sudo systemctl start mongod && sudo systemctl enable mongod

# 3. Clone and setup backend
cd /opt
sudo git clone https://github.com/yourusername/securewatch-ai.git
cd securewatch-ai/backend
python3.11 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
# Edit .env with production values

# 4. Build frontend
cd ../frontend
npm install && npm run build

# 5. Copy built frontend to nginx
sudo cp -r dist /var/www/securewatch

# 6. Configure Nginx (see nginx/nginx.conf)
sudo cp nginx/nginx.conf /etc/nginx/sites-available/securewatch
sudo ln -s /etc/nginx/sites-available/securewatch /etc/nginx/sites-enabled/
sudo nginx -t && sudo systemctl reload nginx

# 7. SSL with Let's Encrypt
sudo certbot --nginx -d yourdomain.com

# 8. Create systemd service for backend
sudo tee /etc/systemd/system/securewatch.service > /dev/null <<EOF
[Unit]
Description=SecureWatch AI Backend
After=network.target mongod.service

[Service]
User=www-data
WorkingDirectory=/opt/securewatch-ai/backend
Environment="PATH=/opt/securewatch-ai/backend/venv/bin"
ExecStart=/opt/securewatch-ai/backend/venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000 --workers 4
Restart=always

[Install]
WantedBy=multi-user.target
EOF

sudo systemctl daemon-reload
sudo systemctl start securewatch
sudo systemctl enable securewatch
```

---

## Environment Variables Reference

| Variable | Description | Default |
|----------|-------------|---------|
| `SECRET_KEY` | JWT signing secret (32+ chars) | auto-generated |
| `ALGORITHM` | JWT algorithm | `HS256` |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | Token lifetime | `60` |
| `MONGODB_URL` | MongoDB connection string | `mongodb://localhost:27017` |
| `MONGODB_DB_NAME` | Database name | `securewatch_ai` |
| `ALLOWED_ORIGINS` | Comma-separated CORS origins | `http://localhost:3000` |
| `APP_ENV` | `development` or `production` | `development` |
| `DEBUG` | Enable API docs & verbose errors | `true` |
| `ADMIN_EMAIL` | Default admin email | `admin@securewatch.ai` |
| `ADMIN_PASSWORD` | Default admin password | see `.env.example` |
| `VIRUSTOTAL_API_KEY` | VirusTotal API (optional) | `""` |
| `ABUSEIPDB_API_KEY` | AbuseIPDB API (optional) | `""` |
| `SMTP_HOST` | Email server for notifications | `smtp.gmail.com` |

---

## Post-Deployment Checklist

- [ ] Change default admin password
- [ ] Set strong `SECRET_KEY` (never commit to git)
- [ ] Configure MongoDB authentication in production
- [ ] Set `DEBUG=false` in production
- [ ] Configure CORS to only allow your frontend domain
- [ ] Enable HTTPS (SSL certificate)
- [ ] Set up MongoDB backups
- [ ] Configure log rotation
- [ ] Add threat intel API keys (VirusTotal, AbuseIPDB)
- [ ] Test all modules with simulated data
- [ ] Run model retraining after collecting real data

---

## Health Check

```bash
# Backend health
curl https://your-backend.onrender.com/health

# Expected response:
# {"status":"healthy","app":"SecureWatch AI","version":"1.0.0","environment":"production"}
```
