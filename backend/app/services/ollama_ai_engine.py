"""
Motor interno de Inteligencia Artificial SIAT-AQP sobre Ollama (VPS / Local).
Disenado para trabajar INTERNAMENTE dentro del flujo principal (NO como chat):
  1) Evaluacion inteligente en vivo de fenomenos naturales (sismos IGP/USGS/EMSC,
     lluvias 6h, caudal Rio Chili, SO2/PM10 Volcan Misti) segun distrito y perfil.
  2) Triaje tactico automatico de alertas SOS y transcripciones de voz para el COE.

Optimizado para VPS con bajos recursos:
- Modelo recomendado: qwen2.5:0.5b (~397 MB RAM, inferencia ~1-2s en CPU).
- keep_alive="15m", num_ctx=1024, num_predict=160, temperature=0.15, format="json".
- Probe de salud rapido (0.6s cacheado 20s) para no bloquear nunca la App ni la Web
  si Ollama esta apagado, reportando honestamente inferencia_real=False y gestion de error.
"""

from __future__ import annotations

import json
import re
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from app.services.firebase_rest_client import cargar_variables_env


class OllamaInternalAIEngine:
    def __init__(self, base_dir: Path):
        env = cargar_variables_env(base_dir)
        self.base_url = (env.get("OLLAMA_URL") or "http://127.0.0.1:11434").rstrip("/")
        if self.base_url.endswith("/api/generate"):
            self.base_url = self.base_url[: -len("/api/generate")]
        self.preferred_model = (env.get("OLLAMA_MODEL") or "siat-aqp-fast").strip()
        self.fallback_models = [
            self.preferred_model,
            "qwen2.5:0.5b",
            "alerta-cayma",
            "llama3.2:1b",
            "qwen2.5:1.5b",
            "tinyllama",
        ]
        self._lock = threading.Lock()
        self._health_cache: tuple[float, dict[str, Any]] = (0.0, {})
        self._eval_cache: dict[str, tuple[float, dict[str, Any]]] = {}
        self._eval_ttl_sec = 25.0

    def _http_json(self, path: str, payload: dict[str, Any] | None = None, timeout: float = 1.0) -> tuple[int, dict[str, Any]]:
        url = f"{self.base_url}{path}"
        headers = {"Accept": "application/json", "User-Agent": "SIAT-AQP-OllamaEngine/3.0"}
        data_bytes = None
        method = "GET"
        if payload is not None:
            method = "POST"
            data_bytes = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            headers["Content-Type"] = "application/json; charset=utf-8"
        req = urllib.request.Request(url, data=data_bytes, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
                return resp.status, (json.loads(raw) if raw else {})
        except urllib.error.HTTPError as e:
            return e.code, {"error": str(e)}
        except Exception as e:
            return 0, {"error": str(e)}

    def estado_ollama(self, forzar: bool = False) -> dict[str, Any]:
        ahora = time.monotonic()
        with self._lock:
            if not forzar and self._health_cache[1] and (ahora - self._health_cache[0]) < 20.0:
                return dict(self._health_cache[1])

        status, data = self._http_json("/api/tags", timeout=0.7)
        if status == 200 and isinstance(data, dict):
            modelos = [str(m.get("name", "")) for m in (data.get("models") or []) if m.get("name")]
            modelo_activo = ""
            for cand in self.fallback_models:
                match = next((m for m in modelos if m == cand or m.startswith(cand + ":")), "")
                if match:
                    modelo_activo = match
                    break
            if not modelo_activo and modelos:
                modelo_activo = modelos[0]
            info = {
                "online": bool(modelo_activo),
                "servicio_activo": True,
                "url": self.base_url,
                "modelo_preferido": self.preferred_model,
                "modelo_activo": modelo_activo or None,
                "modelos_disponibles": modelos[:10],
                "ram_estimada_mb": "~450 MB (qwen2.5:0.5b)",
                "error": None if modelo_activo else "Ollama está encendido pero falta descargar el modelo (ejecuta: ollama pull qwen2.5:0.5b).",
            }
        else:
            info = {
                "online": False,
                "servicio_activo": False,
                "url": self.base_url,
                "modelo_preferido": self.preferred_model,
                "modelo_activo": None,
                "modelos_disponibles": [],
                "ram_estimada_mb": "~450 MB (qwen2.5:0.5b)",
                "error": f"Servicio Ollama no accesible en {self.base_url} (se activará automáticamente al desplegar en VPS).",
            }

        with self._lock:
            self._health_cache = (ahora, info)
        return dict(info)

    def _generar_json(self, system_prompt: str, user_prompt: str, timeout: float = 8.5) -> tuple[dict[str, Any] | None, dict[str, Any]]:
        st = self.estado_ollama()
        if not st.get("online") or not st.get("modelo_activo"):
            return None, {
                "inferencia_real": False,
                "estado_ia": "OLLAMA_NO_DISPONIBLE",
                "modelo": st.get("modelo_preferido"),
                "latencia_ms": 0,
                "error_ia": st.get("error") or "Ollama no disponible.",
            }

        modelo = str(st["modelo_activo"])
        t0 = time.monotonic()
        status, data = self._http_json(
            "/api/generate",
            payload={
                "model": modelo,
                "system": system_prompt,
                "prompt": user_prompt,
                "format": "json",
                "stream": False,
                "keep_alive": "15m",
                "options": {
                    "temperature": 0.15,
                    "top_p": 0.85,
                    "num_ctx": 1024,
                    "num_predict": 170,
                },
            },
            timeout=timeout,
        )
        lat_ms = int((time.monotonic() - t0) * 1000)
        if status != 200 or not data.get("response"):
            return None, {
                "inferencia_real": False,
                "estado_ia": "ERROR_INFERENCIA_OLLAMA",
                "modelo": modelo,
                "latencia_ms": lat_ms,
                "error_ia": str(data.get("error") or f"HTTP {status} desde Ollama"),
            }

        raw_txt = str(data.get("response") or "").strip()
        try:
            parsed = json.loads(raw_txt)
            if not isinstance(parsed, dict):
                raise ValueError("JSON no es objeto")
            return parsed, {
                "inferencia_real": True,
                "estado_ia": "OK",
                "modelo": modelo,
                "latencia_ms": lat_ms,
                "error_ia": None,
            }
        except Exception:
            # Extraer primer bloque JSON si el modelo envolvio texto adicional
            m = re.search(r"\{[\s\S]*\}", raw_txt)
            if m:
                try:
                    parsed = json.loads(m.group(0))
                    if isinstance(parsed, dict):
                        return parsed, {
                            "inferencia_real": True,
                            "estado_ia": "OK",
                            "modelo": modelo,
                            "latencia_ms": lat_ms,
                            "error_ia": None,
                        }
                except Exception:
                    pass
            return None, {
                "inferencia_real": False,
                "estado_ia": "ERROR_FORMATO_JSON",
                "modelo": modelo,
                "latencia_ms": lat_ms,
                "error_ia": "Respuesta no estructurada de Ollama.",
            }

    def evaluar_riesgo_fenomenos(
        self,
        datos_fenomenos: dict[str, Any],
        distrito: str = "Arequipa",
        persona_vulnerable: str = "Ninguna",
    ) -> dict[str, Any]:
        sismo = datos_fenomenos.get("sismo_regional") or {}
        volcan = datos_fenomenos.get("actividad_volcanica") or {}
        rio = datos_fenomenos.get("hidrologia_rios") or {}
        pron6 = datos_fenomenos.get("pronostico_lluvia_6h") or {}
        nivel_max = int(datos_fenomenos.get("nivel_maximo_gravedad") or 0)
        lluvia = float(datos_fenomenos.get("lluvia_mm") or 0.0)
        lluvia_6h = float(pron6.get("lluvia_acumulada_6h_mm") or 0.0)
        temp = datos_fenomenos.get("temperatura_c", 16.0)
        rafagas = datos_fenomenos.get("rafagas_viento_kmh", 0.0)
        so2 = float(volcan.get("so2_volcanico_ugm3") or 0.0)
        pm10 = float(volcan.get("pm10_ceniza_ugm3") or 0.0)
        caudal = float(rio.get("caudal_rio_chili_m3s") or 0.0)

        clave = f"{distrito.lower()}:{persona_vulnerable.lower()}:{nivel_max}:{round(lluvia,1)}:{round(lluvia_6h,1)}:{round(so2,0)}:{sismo.get('magnitud',0)}"
        ahora = time.monotonic()
        with self._lock:
            cached = self._eval_cache.get(clave)
            if cached and (ahora - cached[0]) < self._eval_ttl_sec:
                return dict(cached[1])

        sys_prompt = (
            "Eres el motor interno de evaluacion de riesgos SIAT-AQP (Arequipa, Peru). "
            "NO conversas. Devuelve UNICAMENTE JSON valido con claves: "
            "nivel_riesgo (NORMAL|LIGERO|MODERADO|ALTO|CRITICO), "
            "diagnostico_corto (max 140 chars en espanol), "
            "accion_inmediata (max 140 chars en espanol), "
            "unidad_recomendada (NINGUNA|SERENAZGO|BOMBEROS|SAMU|RESCATE_COE)."
        )
        usr_prompt = (
            f"Distrito: {distrito}. Perfil vulnerable: {persona_vulnerable}. "
            f"Nivel sensores: {nivel_max}/4. Clima: {datos_fenomenos.get('condicion_clima', 'Estable')}, "
            f"temp {temp}C, lluvia actual {lluvia}mm, lluvia proximas 6h {lluvia_6h}mm, rafagas {rafagas}km/h. "
            f"Caudal Rio Chili: {caudal} m3/s. Aire/Volcan Misti: PM10 {pm10} ug/m3, SO2 {so2} ug/m3. "
            f"Sismo mas cercano: M{sismo.get('magnitud', 0)} en {sismo.get('epicentro', 'sin sismos')} "
            f"(a {sismo.get('distancia_km', 0)} km, dentro_zona={bool(sismo.get('usuario_dentro_zona'))})."
        )

        parsed, meta = self._generar_json(sys_prompt, usr_prompt, timeout=7.5)
        if parsed and meta.get("inferencia_real"):
            nivel_out = str(parsed.get("nivel_riesgo") or datos_fenomenos.get("severidad_maxima") or "NORMAL").upper()
            if nivel_out not in ("NORMAL", "LIGERO", "MODERADO", "ALTO", "CRITICO", "CRÍTICO"):
                nivel_out = str(datos_fenomenos.get("severidad_maxima") or "NORMAL").upper()
            res = {
                "inferencia_real": True,
                "estado_ia": "OK",
                "motor_ia": f"Ollama Local/VPS ({meta['modelo']})",
                "modelo": meta["modelo"],
                "latencia_ms": meta["latencia_ms"],
                "nivel_riesgo": nivel_out,
                "diagnostico_corto": str(parsed.get("diagnostico_corto") or "").strip()[:180],
                "accion_inmediata": str(parsed.get("accion_inmediata") or "").strip()[:180],
                "unidad_recomendada": str(parsed.get("unidad_recomendada") or "NINGUNA").strip()[:40],
                "error_ia": None,
            }
            if res["diagnostico_corto"]:
                with self._lock:
                    self._eval_cache[clave] = (ahora, res)
                return dict(res)

        # Respaldo honesto cuando Ollama no esta levantado (nunca finge inferencia_real=True)
        sev_fb = str(datos_fenomenos.get("severidad_maxima") or "NORMAL").upper()
        alertas = datos_fenomenos.get("alertas_tempranas_activas") or []
        if alertas:
            diag_fb = str(alertas[0].get("titulo") or f"Monitoreo activo en {distrito}.")
            acc_fb = str(alertas[0].get("accion") or "Mantén atención a los avisos oficiales del COE.")
            unid_fb = "RESCATE_COE" if nivel_max >= 4 else ("BOMBEROS" if nivel_max == 3 else "SERENAZGO")
        else:
            diag_fb = f"Condiciones estables en {distrito}: {temp}°C, lluvia {lluvia} mm, SO₂ {so2} µg/m³."
            acc_fb = "Sin peligros activos. Mantén tu GPS y alertas tempranas encendidas."
            unid_fb = "NINGUNA"

        return {
            "inferencia_real": False,
            "estado_ia": meta.get("estado_ia") or "OLLAMA_NO_DISPONIBLE",
            "motor_ia": "Respaldo Determinista (Ollama en espera de VPS)",
            "modelo": meta.get("modelo") or self.preferred_model,
            "latencia_ms": meta.get("latencia_ms") or 0,
            "nivel_riesgo": sev_fb,
            "diagnostico_corto": diag_fb[:180],
            "accion_inmediata": acc_fb[:180],
            "unidad_recomendada": unid_fb,
            "error_ia": meta.get("error_ia"),
        }

    def triaje_emergencia_sos(
        self,
        descripcion: str,
        tipo_sugerido: str = "sismo",
        distrito: str = "Cayma",
        zona_cercana: str = "Arequipa Metropolitana",
        en_zona_critica: bool = False,
        persona_vulnerable: str = "Ninguna",
    ) -> dict[str, Any]:
        sys_prompt = (
            "Eres el motor interno de triaje de emergencias del COE Arequipa (SIAT-AQP). "
            "NO conversas. Devuelve UNICAMENTE JSON valido con claves: "
            "tipo_detectado (sismo|incendio|deslizamiento|medica|seguridad|sos_critico), "
            "prioridad_ia (CRITICO|ALTO|MODERADO), "
            "confianza_ia (numero 0.0 a 1.0), "
            "unidad_recomendada (texto corto ej. 'Rescate Bomberos + Ambulancia SAMU'), "
            "resumen_tactico (1 frase corta max 130 chars para el operador COE), "
            "accion_inmediata (1 instruccion corta max 130 chars para el ciudadano)."
        )
        usr_prompt = (
            f"Reporte ciudadano en {distrito} (cerca de {zona_cercana}, zona_critica={en_zona_critica}, "
            f"persona_vulnerable={persona_vulnerable}, tipo_inicial={tipo_sugerido}): {descripcion}"
        )

        parsed, meta = self._generar_json(sys_prompt, usr_prompt, timeout=6.5)
        if parsed and meta.get("inferencia_real"):
            tipo_ok = str(parsed.get("tipo_detectado") or tipo_sugerido).strip().lower()
            if tipo_ok not in ("sismo", "incendio", "deslizamiento", "medica", "seguridad", "sos_critico"):
                tipo_ok = tipo_sugerido
            prio_ok = str(parsed.get("prioridad_ia") or ("CRITICO" if en_zona_critica else "ALTO")).upper()
            if prio_ok not in ("CRITICO", "ALTO", "MODERADO"):
                prio_ok = "CRITICO" if en_zona_critica else "ALTO"
            try:
                conf = max(0.05, min(0.99, round(float(parsed.get("confianza_ia", 0.90)), 2)))
            except Exception:
                conf = 0.90
            return {
                "inferencia_real": True,
                "estado_ia": "OK",
                "motor_ia": f"Ollama Triaje COE ({meta['modelo']})",
                "modelo": meta["modelo"],
                "latencia_ms": meta["latencia_ms"],
                "tipo_detectado": tipo_ok,
                "prioridad_ia": prio_ok,
                "confianza_ia": conf,
                "unidad_recomendada": str(parsed.get("unidad_recomendada") or "Rescate COE + Ambulancia SAMU")[:90],
                "resumen_tactico": str(parsed.get("resumen_tactico") or f"Emergencia {tipo_ok} en {distrito}")[:160],
                "accion_inmediata": str(parsed.get("accion_inmediata") or "Evacúe hacia zona segura y mantenga el GPS activo.")[:160],
                "error_ia": None,
            }

        # Respaldo determinista si Ollama esta apagado (transparente: inferencia_real=False)
        txt = (descripcion or "").lower()
        if any(k in txt for k in ("incendio", "fuego", "humo", "gas", "quema")):
            tipo_fb, unid_fb, prio_fb = "incendio", "Bomberos CGBVP (116) + Serenazgo", "ALTO"
        elif any(k in txt for k in ("herido", "sangre", "ambulancia", "desmay", "infarto", "medico")):
            tipo_fb, unid_fb, prio_fb = "medica", "Ambulancia SAMU (106) + Paramédicos", "ALTO"
        elif any(k in txt for k in ("huaico", "lodo", "torrentera", "lluvia", "inund", "desliz")):
            tipo_fb, unid_fb, prio_fb = "deslizamiento", "Rescate COE + Bomberos + Serenazgo", "CRITICO"
        elif any(k in txt for k in ("sismo", "temblor", "terremoto", "derrumbe", "sacud")):
            tipo_fb, unid_fb, prio_fb = "sismo", "Brigada Rescate + Ambulancia SAMU", "CRITICO"
        else:
            tipo_fb = tipo_sugerido or "sos_critico"
            prio_fb = "CRITICO" if (en_zona_critica or tipo_fb in ("sismo", "sos_critico", "deslizamiento")) else "ALTO"
            unid_fb = "Unidad Rescate COE + Ambulancia" if prio_fb == "CRITICO" else "Serenazgo + PNP"

        return {
            "inferencia_real": False,
            "estado_ia": meta.get("estado_ia") or "OLLAMA_NO_DISPONIBLE",
            "motor_ia": "Respaldo Determinista (Ollama en espera de VPS)",
            "modelo": meta.get("modelo") or self.preferred_model,
            "latencia_ms": meta.get("latencia_ms") or 0,
            "tipo_detectado": tipo_fb,
            "prioridad_ia": prio_fb,
            "confianza_ia": 0.85,
            "unidad_recomendada": unid_fb,
            "resumen_tactico": f"Triaje automático {prio_fb} ({tipo_fb}) en {distrito} — {zona_cercana}."[:160],
            "accion_inmediata": "Evacúe hacia zona segura y mantenga ubicación GPS activa.",
            "error_ia": meta.get("error_ia"),
        }
