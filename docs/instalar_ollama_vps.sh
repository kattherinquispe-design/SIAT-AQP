#!/usr/bin/env bash
# Instalador rapido de Ollama ultraliviano (qwen2.5:0.5b ~450 MB RAM) para VPS Linux (Ubuntu/Debian)
set -e

echo "[1/4] Instalando Ollama en el VPS..."
if ! command -v ollama >/dev/null 2>&1; then
  curl -fsSL https://ollama.com/install.sh | sh
fi

echo "[2/4] Configurando Ollama solo en localhost (seguridad) con bajo consumo de RAM..."
sudo mkdir -p /etc/systemd/system/ollama.service.d
cat <<'EOF' | sudo tee /etc/systemd/system/ollama.service.d/siat-aqp.conf >/dev/null
[Service]
Environment="OLLAMA_HOST=127.0.0.1:11434"
Environment="OLLAMA_MAX_LOADED_MODELS=1"
Environment="OLLAMA_NUM_PARALLEL=2"
Environment="OLLAMA_KEEP_ALIVE=15m"
EOF
sudo systemctl daemon-reload
sudo systemctl enable --now ollama
sleep 2

echo "[3/4] Descargando modelo ultraliviano qwen2.5:0.5b (~397 MB) y creando siat-aqp-fast..."
ollama pull qwen2.5:0.5b
ollama create siat-aqp-fast -f backend/app/ml/Modelfile.cayma

echo "[4/4] Probando inferencia JSON en vivo..."
curl -s http://127.0.0.1:11434/api/generate -d '{
  "model": "siat-aqp-fast",
  "prompt": "Distrito: Cayma. Lluvia 12mm en Torrentera El Chullo. Devuelve JSON con nivel_riesgo, diagnostico_corto, accion_inmediata, unidad_recomendada.",
  "format": "json",
  "stream": false
}'
echo ""
echo "[OK] Ollama siat-aqp-fast listo en http://127.0.0.1:11434 (solo accesible desde tu VPS)."
