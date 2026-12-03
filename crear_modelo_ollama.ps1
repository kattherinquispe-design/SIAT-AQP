Write-Host "Descargando modelo ultraliviano qwen2.5:0.5b (~397 MB RAM, ideal para VPS)..." -ForegroundColor Cyan
ollama pull qwen2.5:0.5b
ollama create siat-aqp-fast -f backend/app/ml/Modelfile.cayma
Write-Host "[OK] Modelo 'siat-aqp-fast' listo y optimizado para bajo consumo en SIAT-AQP." -ForegroundColor Green
