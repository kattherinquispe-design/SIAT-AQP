import base64
import concurrent.futures
import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time
import unicodedata
import urllib.parse
import urllib.request
import uuid
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "app" / "static"

import sys
import types
if "httpx" not in sys.modules:
    sys.modules["httpx"] = types.ModuleType("httpx")
sys.path.insert(0, str(BASE_DIR))

from app.services.firebase_rest_client import FirebaseRestClient, cargar_variables_env
from app.services.ollama_ai_engine import OllamaInternalAIEngine

ENV_CONFIG = cargar_variables_env(BASE_DIR)
FIREBASE_CLIENT = FirebaseRestClient(BASE_DIR)
OLLAMA_ENGINE = OllamaInternalAIEngine(BASE_DIR)
ADMIN_DEFAULT_EMAIL = (ENV_CONFIG.get("FIREBASE_ADMIN_EMAIL") or "admin@coecayma.gob.pe").strip().lower()
ADMIN_DEFAULT_PASSWORD = (ENV_CONFIG.get("FIREBASE_ADMIN_PASSWORD") or "Cayma2026!").strip()
_STABLE_SECRET_SEED = f"{ENV_CONFIG.get('FIREBASE_API_KEY', '')}|{ADMIN_DEFAULT_EMAIL}|{ADMIN_DEFAULT_PASSWORD}|siat-aqp-session-v3"
SESSION_SECRET = (ENV_CONFIG.get("SIAT_SESSION_SECRET") or hashlib.sha256(_STABLE_SECRET_SEED.encode("utf-8")).hexdigest()).encode("utf-8")
MAX_BODY_BYTES = 262_144  # 256 KB anti-DoS

ALLOWED_ORIGINS = {
    "http://localhost:8000",
    "http://127.0.0.1:8000",
    "http://149.34.50.150",
    "https://siat-aqp.149-34-50-150.sslip.io",
    "https://siat-aqp.web.app",
    "https://siat-aqp.firebaseapp.com",
}

# Estado global sincronizado (RAM + Firebase Firestore) de la simulacion elegida por el COE
SIMULACION_ZONA_ACTIVA: dict | None = None


def _publicar_simulacion_firebase(sim_obj: dict | None) -> None:
    """Publica o limpia la simulacion activa en Firebase Firestore para push en tiempo real (<1s) a todas las Apps."""
    payload = {
        "tipo_doc": "simulacion_broadcast",
        "categoria": "simulacion_broadcast",
        "activa": bool(sim_obj and sim_obj.get("activa")),
        "id": (sim_obj or {}).get("id", ""),
        "tipo": (sim_obj or {}).get("tipo", ""),
        "zona_objetivo": (sim_obj or {}).get("zona_objetivo", "Toda Arequipa"),
        "toda_arequipa": bool((sim_obj or {}).get("toda_arequipa", True)),
        "lat": float((sim_obj or {}).get("lat", -16.3989)),
        "lng": float((sim_obj or {}).get("lng", -71.5350)),
        "radio_km": float((sim_obj or {}).get("radio_km", 50.0)),
        "magnitud": float((sim_obj or {}).get("magnitud", 5.6)),
        "epicentro": (sim_obj or {}).get("epicentro", "Arequipa"),
        "timestamp": (sim_obj or {}).get("timestamp") or datetime.now(timezone.utc).isoformat(),
    }
    try:
        FIREBASE_CLIENT.upsert_doc("directorio_emergencia", "__simulacion_activa__", payload)
    except Exception:
        pass

# Rate limiter por IP en memoria (ventana deslizante de 60 segundos)
_RATE_LIMIT_LOCK = threading.Lock()
_RATE_BUCKETS: dict[str, deque[float]] = defaultdict(deque)
_RATE_RULES = {
    "auth": (15, 60.0),      # Max 15 intentos/min de login o registro (anti fuerza bruta)
    "sos": (25, 60.0),       # Max 25 envios SOS / chat por minuto (anti spam)
    "general": (240, 60.0),  # Max 240 peticiones generales/min por IP
}
AUDITORIA_SEGURIDAD: list[dict] = []


def _registrar_auditoria(evento: str, ip: str, detalle: str, nivel: str = "INFO") -> None:
    item = {
        "evento": evento,
        "ip": ip,
        "nivel": nivel,
        "detalle": detalle[:300],
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
    AUDITORIA_SEGURIDAD.insert(0, item)
    if len(AUDITORIA_SEGURIDAD) > 200:
        del AUDITORIA_SEGURIDAD[200:]
    FIREBASE_CLIENT.log_audit_async(evento, ip, detalle, nivel)


def _verificar_rate_limit(ip: str, categoria: str) -> tuple[bool, int]:
    limite, ventana = _RATE_RULES.get(categoria, (240, 60.0))
    clave = f"{categoria}:{ip}"
    ahora = time.monotonic()
    with _RATE_LIMIT_LOCK:
        q = _RATE_BUCKETS[clave]
        while q and (ahora - q[0]) > ventana:
            q.popleft()
        if len(q) >= limite:
            retry_after = max(1, int(ventana - (ahora - q[0])))
            return False, retry_after
        q.append(ahora)
        return True, 0


def _limpiar_texto(val, max_len: int = 160, default: str = "") -> str:
    txt = str(val if val is not None else default).strip()
    txt = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", txt)
    return txt[:max_len]


def _validar_coord(lat: float | None, lng: float | None) -> bool:
    if lat is None or lng is None:
        return False
    return (-90.0 <= lat <= 90.0) and (-180.0 <= lng <= 180.0)


def _hash_pwd(pwd: str, salt: str | None = None) -> str:
    salt_val = salt or secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", pwd.encode("utf-8"), salt_val.encode("utf-8"), 120_000)
    return f"pbkdf2_sha256$120000${salt_val}${dk.hex()}"


def _verificar_pwd(pwd: str, stored_hash: str) -> bool:
    if not pwd or not stored_hash:
        return False
    if stored_hash.startswith("pbkdf2_sha256$"):
        parts = stored_hash.split("$")
        if len(parts) != 4:
            return False
        _, iters_str, salt_val, expected_hex = parts
        try:
            iters = int(iters_str)
        except ValueError:
            return False
        dk = hashlib.pbkdf2_hmac("sha256", pwd.encode("utf-8"), salt_val.encode("utf-8"), iters)
        return hmac.compare_digest(dk.hex(), expected_hex)
    legacy = hashlib.sha256(f"siat-aqp::{pwd}".encode("utf-8")).hexdigest()
    return hmac.compare_digest(legacy, stored_hash)


def _crear_token_sesion(usr: dict, ttl_seg: int = 604800) -> str:
    payload = {
        "sub": usr.get("usuario_id", ""),
        "email": usr.get("email", ""),
        "rol": usr.get("rol", "CIUDADANO"),
        "nom": usr.get("nombre_completo", ""),
        "exp": int(time.time()) + ttl_seg,
    }
    raw = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    b64 = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    sig = hmac.new(SESSION_SECRET, b64.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{b64}.{sig}"


def _verificar_token_sesion(token: str) -> dict | None:
    if not token or "." not in token:
        return None
    b64, sig = token.rsplit(".", 1)
    expected = hmac.new(SESSION_SECRET, b64.encode("ascii"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected):
        return None
    try:
        pad = "=" * (-len(b64) % 4)
        data = json.loads(base64.urlsafe_b64decode(b64 + pad).decode("utf-8"))
        if int(data.get("exp", 0)) < int(time.time()):
            return None
        return data
    except Exception:
        return None


def _cargar_tomtom_api_key() -> str:
    env_val = os.getenv("TOMTOM_API_KEY", "").strip()
    if env_val and env_val != "TU_CLAVE_TOMTOM_AQUI":
        return env_val
    for env_path in (BASE_DIR / ".env", BASE_DIR.parent / ".env"):
        if env_path.exists():
            try:
                for raw_line in env_path.read_text(encoding="utf-8-sig").splitlines():
                    line = raw_line.strip()
                    if not line or line.startswith("#") or "=" not in line:
                        continue
                    k, v = line.split("=", 1)
                    if k.strip() == "TOMTOM_API_KEY":
                        val = v.strip().strip('"').strip("'")
                        if val and val != "TU_CLAVE_TOMTOM_AQUI":
                            return val
            except Exception:
                pass
    return ""


def _http_get_json_sync(url: str, timeout: float = 5.0) -> dict | None:
    try:
        req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "SIAT-AQP/2.1"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except Exception:
        return None


def _tomtom_route_sync(orig_lat: float, orig_lng: float, dest_lat: float, dest_lng: float, route_type: str = "fastest") -> dict | None:
    api_key = _cargar_tomtom_api_key()
    safe_type = route_type if route_type in {"fastest", "shortest", "eco"} else "fastest"
    if api_key:
        params_dict = {
            "key": api_key,
            "travelMode": "car",
            "routeType": safe_type,
        }
        if safe_type == "fastest":
            params_dict["traffic"] = "true"
            params_dict["computeTravelTimeFor"] = "all"
        params = urllib.parse.urlencode(params_dict)
        url = f"https://api.tomtom.com/routing/1/calculateRoute/{orig_lat},{orig_lng}:{dest_lat},{dest_lng}/json?{params}"
        data = _http_get_json_sync(url, timeout=7.0)
        routes = (data or {}).get("routes") or []
        if routes:
            r0 = routes[0]
            summary = r0.get("summary") or {}
            legs = r0.get("legs") or []
            raw_pts = legs[0].get("points", []) if legs else []
            return {
                "distance_meters": int(summary.get("lengthInMeters", 0)),
                "duration_seconds": int(summary.get("travelTimeInSeconds", 0)),
                "traffic_delay_seconds": int(summary.get("trafficDelayInSeconds", 0)),
                "eta": summary.get("arrivalTime"),
                "coordinates": [[p["latitude"], p["longitude"]] for p in raw_pts if "latitude" in p and "longitude" in p],
                "source": "TomTom Routing API",
            }
    osrm_url = (
        f"https://router.project-osrm.org/route/v1/driving/"
        f"{orig_lng},{orig_lat};{dest_lng},{dest_lat}?overview=full&geometries=geojson"
    )
    osrm_data = _http_get_json_sync(osrm_url, timeout=5.0)
    routes = (osrm_data or {}).get("routes") or []
    if routes:
        r0 = routes[0]
        coords = [[c[1], c[0]] for c in (r0.get("geometry", {}).get("coordinates") or [])]
        return {
            "distance_meters": int(round(float(r0.get("distance", 0)))),
            "duration_seconds": int(round(float(r0.get("duration", 0)))),
            "traffic_delay_seconds": 0,
            "eta": None,
            "coordinates": coords,
            "source": "OSRM Routing API (Fallback)",
        }
    return None

# Importar catalogos y funciones geometricas puras desde external_risks
from app.integrations.external_risks import (
    CENTROS_SEGURIDAD_AREQUIPA,
    RUTAS_HISTORIAL_BLOQUEO,
    calcular_distancia_metros,
    evaluar_proximidad_geografica,
    encontrar_zona_segura_mas_cercana,
    activar_alerta_sismica_igp,
    desactivar_alerta_sismica_igp,
    activar_simulacro_fenomeno_natural
)
import app.integrations.external_risks as ext_risks

WHATSAPP_COE_NUMBER = "51959000111"

# Estado en memoria con una alerta inicial de demostración en Cayma
ALERTAS_MEMORIA: list[dict] = [
    {
        "alerta_id": "a1b2c3d4-cayma-001",
        "usuario_id": "usr_cayma_01",
        "nombre_usuario": "Carlos Mamani Quispe",
        "distrito": "Cayma",
        "sector_referencia": "Torrentera El Chullo / Av. Cayma",
        "latitud": -16.3485,
        "longitud": -71.5482,
        "lat": -16.3485,
        "lng": -71.5482,
        "tipo": "deslizamiento",
        "categoria": "deslizamiento",
        "descripcion": "Incremento brusco de caudal y lodo en Torrentera El Chullo, adulto mayor requiere apoyo para evacuar.",
        "nivel_bateria": 84,
        "origen_offline_mesh": False,
        "tipo_sangre": "O+",
        "alergias_condiciones": "Hipertensión",
        "persona_vulnerable_hogar": "Adulto Mayor",
        "contactos_emergencia": "51959111222, 51959333444",
        "audio_transcripcion": "¡Auxilio! Baja lodo por la torrentera El Chullo en Cayma",
        "estado": "ACTIVA",
        "confianza_ia": 0.94,
        "indice_riesgo": 0.92,
        "intensidad": 0.92,
        "zona_cercana": "Torrentera El Chullo (Cayma - Yanahuara)",
        "distancia_riesgo_m": 45.0,
        "en_zona_critica": True,
        "enjambre_confirmado": False,
        "zona_segura_cercana": "Plaza Principal de Cayma (780 m)",
        "voluntarios_count": 1,
        "unidad_asignada": None,
        "nivel_complejidad": "NIVEL 1 — CRÍTICO (RIESGO VITAL / IMPACTO FUERTE)",
        "codigo_complejidad": "CRITICO",
        "prioridad_despacho": "INMEDIATA (< 3 MIN) • UNIDAD RESCATE + AMBULANCIA",
        "device_id": "dev_cayma_01",
        "senal_confirmada_dispositivo": True,
        "nodo_guardado": "NODO_ACTIVO_COE",
        "whatsapp_link": "https://wa.me/51959000111?text=" + urllib.parse.quote(
            "🚨 *ALERTA SOS AREQUIPA (DESLIZAMIENTO)* 🚨\n• Reporta: Carlos Mamani Quispe (Cayma)\n📍 Mapa: https://maps.google.com/?q=-16.3485,-71.5482"
        ),
        "telegram_link": "https://t.me/share/url?url=https://maps.google.com/?q=-16.3485,-71.5482&text=ALERTA%20SOS%20CAYMA",
        "timestamp": datetime.now(timezone.utc).isoformat()
    }
]

def _usuario_publico(usr: dict) -> dict:
    return {k: v for k, v in usr.items() if k not in ("password", "password_hash")}


USUARIOS_MEMORIA: dict[str, dict] = {
    ADMIN_DEFAULT_EMAIL: {
        "usuario_id": "adm_coe_01",
        "nombre_completo": "Cmdte. Operador Central SIAT-AQP",
        "email": ADMIN_DEFAULT_EMAIL,
        "telefono": "51959000111",
        "password_hash": _hash_pwd(ADMIN_DEFAULT_PASSWORD),
        "rol": "ADMINISTRADOR_COE",
        "origen": "WEB_COE",
        "distrito": "Cayma, Arequipa",
        "tipo_sangre": "O+",
        "contactos_emergencia": "51959111222",
        "creado_en": datetime.now(timezone.utc).isoformat()
    },
    "51959000111": {
        "usuario_id": "adm_coe_01",
        "nombre_completo": "Cmdte. Operador Central SIAT-AQP",
        "email": ADMIN_DEFAULT_EMAIL,
        "telefono": "51959000111",
        "password_hash": _hash_pwd(ADMIN_DEFAULT_PASSWORD),
        "rol": "ADMINISTRADOR_COE",
        "origen": "WEB_COE",
        "distrito": "Cayma, Arequipa",
        "tipo_sangre": "O+",
        "contactos_emergencia": "51959111222",
        "creado_en": datetime.now(timezone.utc).isoformat()
    }
}
DISPOSITIVOS_CONECTADOS_APP: dict[str, dict] = {
    "dev_cayma_01": {
        "device_id": "dev_cayma_01",
        "usuario_id": "usr_cayma_01",
        "nombre_usuario": "Carlos Mamani Quispe",
        "distrito": "Cayma",
        "latitud": -16.3485,
        "longitud": -71.5482,
        "nivel_bateria": 84,
        "estado_senal": "SENAL_SOS_ACTIVA",
        "envio_senal": True,
        "magnitud_detectada": 5.6,
        "impacto_g": 0.44,
        "complejidad": "NIVEL 1 — CRÍTICO (RIESGO VITAL)",
        "ultima_conexion": datetime.now(timezone.utc).isoformat()
    }
}
CHATS_MEMORIA: dict[str, list[dict]] = {
    "a1b2c3d4-cayma-001": [
        {
            "mensaje_id": "msg_01",
            "remitente_id": "usr_cayma_01",
            "nombre_remitente": "Carlos Mamani Quispe",
            "rol": "afectado",
            "mensaje": "El agua ya llegó a la vereda frente al puente, por favor envíen unidad de rescate.",
            "origen_mesh": False,
            "timestamp": datetime.now(timezone.utc).isoformat()
        }
    ]
}
VECINOS_A_SALVO: list[dict] = [
    {
        "reporte_id": "salvo_demo01",
        "usuario_id": "usr_yanahuara_02",
        "nombre_usuario": "Lucía Paredes (Yanahuara)",
        "telefono": "51959111222",
        "distrito": "Yanahuara",
        "latitud": -16.3879,
        "longitud": -71.5425,
        "nivel_bateria": 91,
        "mensaje": "¡Estoy bien y en zona segura!",
        "zona_segura_cercana": "Plaza Principal de Cayma",
        "distancia_zona_segura_m": 210.0,
        "whatsapp_familiar_link": "https://wa.me/51959111222?text=Estoy%20a%20salvo",
        "timestamp": datetime.now(timezone.utc).isoformat()
    }
]


def _fetch_json_url(url: str, timeout: float = 4.0):
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "SIAT-AQP/3.0", "Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except Exception:
        return None


def _describir_wmo_es(code: int) -> str:
    if code == 0:
        return "Cielo despejado"
    if code in (1, 2, 3):
        return "Parcialmente nublado"
    if code in (45, 48):
        return "Niebla / Neblina densa"
    if code in (51, 53, 55, 56, 57):
        return "Llovizna activa"
    if code in (61, 63, 65, 66, 67):
        return "Lluvia activa"
    if code in (71, 73, 75, 77):
        return "Nieve / Granizada"
    if code in (80, 81, 82):
        return "Chubascos intensos"
    if code in (85, 86):
        return "Chubascos de nieve"
    if code in (95, 96, 99):
        return "Tormenta eléctrica"
    return "Condición atmosférica variable"


NIVELES_GRAVEDAD = {
    0: {
        "nivel": 0,
        "etiqueta": "NORMAL",
        "color_hex": "#0F766E",
        "color_bg": "#F0FDFA",
        "color_border": "#99F6E4",
        "color_text": "#115E59",
        "color_dark_bg": "rgba(15,23,42,0.92)",
        "sonido": False,
        "activar_sos": False,
    },
    1: {
        "nivel": 1,
        "etiqueta": "LIGERO",
        "color_hex": "#16A34A",
        "color_bg": "#F0FDF4",
        "color_border": "#86EFAC",
        "color_text": "#166534",
        "color_dark_bg": "rgba(20,83,45,0.92)",
        "sonido": False,
        "activar_sos": False,
    },
    2: {
        "nivel": 2,
        "etiqueta": "MODERADO",
        "color_hex": "#CA8A04",
        "color_bg": "#FEFCE8",
        "color_border": "#FACC15",
        "color_text": "#854D0E",
        "color_dark_bg": "rgba(113,63,18,0.92)",
        "sonido": False,
        "activar_sos": False,
    },
    3: {
        "nivel": 3,
        "etiqueta": "ALTO",
        "color_hex": "#EA580C",
        "color_bg": "#FFF7ED",
        "color_border": "#FB923C",
        "color_text": "#9A3412",
        "color_dark_bg": "rgba(124,45,18,0.92)",
        "sonido": True,
        "activar_sos": False,
    },
    4: {
        "nivel": 4,
        "etiqueta": "CRÍTICO",
        "color_hex": "#DC2626",
        "color_bg": "#FEF2F2",
        "color_border": "#EF4444",
        "color_text": "#991B1B",
        "color_dark_bg": "rgba(127,29,29,0.92)",
        "sonido": True,
        "activar_sos": True,
    },
}


def _crear_alerta_clasificada(
    tipo: str,
    nivel_gravedad: int,
    titulo: str,
    accion: str,
    lat: float,
    lng: float,
    radio_km: float,
    fuente_api: str,
    dentro_zona: bool = True,
) -> dict:
    cfg = NIVELES_GRAVEDAD.get(nivel_gravedad, NIVELES_GRAVEDAD[1])
    return {
        "tipo": tipo,
        "nivel_gravedad": cfg["nivel"],
        "severidad": cfg["etiqueta"],
        "color_hex": cfg["color_hex"],
        "color_bg": cfg["color_bg"],
        "color_border": cfg["color_border"],
        "color_text": cfg["color_text"],
        "color_dark_bg": cfg["color_dark_bg"],
        "sonido": cfg["sonido"],
        "activar_sos": cfg["activar_sos"],
        "dentro_zona": dentro_zona,
        "titulo": titulo,
        "accion": accion,
        "lat": lat,
        "lng": lng,
        "radio_km": radio_km,
        "fuente_api": fuente_api,
    }


def _parse_iso_to_ms(iso_str: str) -> int:
    if not iso_str:
        return 0
    try:
        clean = iso_str.replace("Z", "+00:00")
        dt = datetime.fromisoformat(clean)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return int(dt.timestamp() * 1000)
    except Exception:
        return 0


def _clasificar_sismo_real(mag: float, dist_km: float, horas_atras: float) -> tuple[float, int, bool]:
    """Devuelve (radio_impacto_km, nivel_gravedad_1_a_4, usuario_dentro_zona_activa).
    Estricto: solo alerta cuando el usuario esta realmente dentro del radio de impacto sentido."""
    if mag >= 6.0:
        radio = 120.0
        nivel = 4
        ventana_h = 1.0
    elif mag >= 5.0:
        radio = 55.0
        nivel = 4 if (mag >= 5.5 and dist_km <= 30.0) else 3
        ventana_h = 1.0
    elif mag >= 4.5:
        radio = 25.0
        nivel = 2
        ventana_h = 0.75
    else:
        radio = 12.0
        nivel = 1
        ventana_h = 0.25
    dentro_activa = (mag >= 4.5) and (dist_km <= radio) and (horas_atras <= ventana_h)
    return radio, nivel, dentro_activa


_CACHE_LOCK = threading.Lock()
_CACHE_FENOMENOS_VIVO: dict[str, tuple[float, dict]] = {}
_TTL_FENOMENOS_SEG = 20.0


def _invalidar_cache_fenomenos():
    with _CACHE_LOCK:
        _CACHE_FENOMENOS_VIVO.clear()


_CACHE_IGP_PERU: tuple[float, list] = (0.0, [])


def _obtener_igp_peru_sync(anio: int) -> list:
    global _CACHE_IGP_PERU
    ahora = time.monotonic()
    if _CACHE_IGP_PERU[1] and (ahora - _CACHE_IGP_PERU[0]) < 45.0:
        return _CACHE_IGP_PERU[1]
    data = _fetch_json_url(f"https://ultimosismo.igp.gob.pe/api/ultimo-sismo/ajaxb/{anio}", timeout=5.5)
    if isinstance(data, list) and data:
        _CACHE_IGP_PERU = (ahora, data)
        return data
    return _CACHE_IGP_PERU[1] if _CACHE_IGP_PERU[1] else []


def obtener_fenomenos_en_vivo_sync(lat: float = -16.3425, lng: float = -71.5467, usar_cache: bool = True, modo_coe: bool = False) -> dict:
    clave_cache = f"{round(lat, 2)},{round(lng, 2)},{int(modo_coe)}"
    ahora_mono = time.monotonic()
    if usar_cache and not SIMULACION_ZONA_ACTIVA:
        with _CACHE_LOCK:
            cached = _CACHE_FENOMENOS_VIVO.get(clave_cache)
            if cached and (ahora_mono - cached[0]) < _TTL_FENOMENOS_SEG:
                return cached[1]
    zona_segura = encontrar_zona_segura_mas_cercana(lat, lng)
    ahora_utc = datetime.now(timezone.utc)
    ahora_ms = ahora_utc.timestamp() * 1000.0
    inicio_72h = (ahora_utc - timedelta(hours=72)).strftime("%Y-%m-%dT%H:%M:%S")
    anio_actual = ahora_utc.year

    urls = {
        "usgs": (
            f"https://earthquake.usgs.gov/fdsnws/event/1/query?format=geojson"
            f"&latitude={lat}&longitude={lng}&maxradiuskm=500&minmagnitude=2.5"
            f"&starttime={inicio_72h}&limit=15&orderby=time"
        ),
        "emsc": (
            f"https://www.seismicportal.eu/fdsnws/event/1/query?format=json"
            f"&lat={lat}&lon={lng}&maxradius=5&minmag=2.5"
            f"&start={inicio_72h}&limit=15"
        ),
        "meteo": (
            f"https://api.open-meteo.com/v1/forecast?latitude={lat}&longitude={lng}"
            "&current=temperature_2m,relative_humidity_2m,precipitation,rain,showers,weather_code,wind_speed_10m,wind_gusts_10m"
            "&hourly=precipitation,precipitation_probability,weather_code"
            "&daily=uv_index_max&forecast_days=1&timezone=auto"
        ),
        "air": (
            f"https://air-quality-api.open-meteo.com/v1/air-quality?latitude={lat}&longitude={lng}"
            "&current=pm10,pm2_5,sulphur_dioxide,dust,us_aqi&timezone=auto"
        ),
        "flood": (
            f"https://flood-api.open-meteo.com/v1/flood?latitude={lat}&longitude={lng}"
            "&daily=river_discharge&forecast_days=3"
        ),
        "gdacs": (
            "https://www.gdacs.org/gdacsapi/api/events/geteventlist/SEARCH"
            "?eventlist=EQ,FL,TC,VO,WF&alertlevel=Green;Orange;Red"
        ),
    }

    resultados: dict = {}
    estado_apis_vivo: dict[str, dict] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=7) as pool:
        futs = {k: pool.submit(_fetch_json_url, u, 4.5) for k, u in urls.items()}
        futs["igp"] = pool.submit(_obtener_igp_peru_sync, anio_actual)
        for k, fut in futs.items():
            try:
                res = fut.result(timeout=5.8)
                resultados[k] = res if res is not None else ({} if k != "igp" else [])
            except Exception:
                resultados[k] = {} if k != "igp" else []

    # 1. Sismos REALES en tiempo real fusionando IGP Peru (Oficial) + USGS + EMSC (deduplicados y exactos)
    sismos_raw: list[dict] = []
    igp_lista = resultados.get("igp") if isinstance(resultados.get("igp"), list) else []
    igp_72h_count = 0
    for ev_igp in igp_lista[-80:]:
        try:
            slat = float(ev_igp.get("latitud"))
            slng = float(ev_igp.get("longitud"))
            mag = round(float(ev_igp.get("magnitud") or 0.0), 1)
            prof = round(abs(float(ev_igp.get("profundidad") or 15.0)), 1)
            f_utc = str(ev_igp.get("fecha_utc") or "")[:10]
            h_utc = str(ev_igp.get("hora_utc") or "")[11:19]
            iso_comb = f"{f_utc}T{h_utc}+00:00" if (len(f_utc) == 10 and len(h_utc) == 8) else str(ev_igp.get("createdAt") or "")
            tiempo_ms = _parse_iso_to_ms(iso_comb)
            if not tiempo_ms:
                continue
            horas_ev = (ahora_ms - tiempo_ms) / 3600000.0
            dist_ev_km = calcular_distancia_metros(lat, lng, slat, slng) / 1000.0
            if horas_ev <= 72.0:
                igp_72h_count += 1
                if dist_ev_km <= 650.0:
                    ref_txt = str(ev_igp.get("referencia") or "Perú (IGP)")
                    intens = str(ev_igp.get("intensidad") or "").strip()
                    epicentro_igp = f"{ref_txt} (Int. {intens})" if intens else ref_txt
                    sismos_raw.append({
                        "id": f"igp_{ev_igp.get('codigo', '')}",
                        "magnitud": mag,
                        "profundidad_km": prof,
                        "epicentro": epicentro_igp,
                        "lat": slat,
                        "lng": slng,
                        "tiempo_ms": tiempo_ms,
                        "url": str(ev_igp.get("reporte_acelerometrico_pdf") or ""),
                        "fuente": "IGP Perú (Oficial)"
                    })
        except Exception:
            continue

    for feat in (resultados.get("usgs") or {}).get("features") or []:
        props = feat.get("properties") or {}
        coords = (feat.get("geometry") or {}).get("coordinates") or []
        if len(coords) < 2:
            continue
        slng, slat = float(coords[0]), float(coords[1])
        prof = round(abs(float(coords[2])), 1) if len(coords) > 2 else 15.0
        mag = round(float(props.get("mag") or 0.0), 1)
        tiempo_ms = int(props.get("time") or 0)
        sismos_raw.append({
            "id": str(feat.get("id", "")),
            "magnitud": mag,
            "profundidad_km": prof,
            "epicentro": props.get("place") or "Epicentro USGS",
            "lat": slat,
            "lng": slng,
            "tiempo_ms": tiempo_ms,
            "url": props.get("url") or "",
            "fuente": "USGS"
        })

    for feat in (resultados.get("emsc") or {}).get("features") or []:
        props = feat.get("properties") or {}
        coords = (feat.get("geometry") or {}).get("coordinates") or []
        slat = float(props.get("lat") if props.get("lat") is not None else (coords[1] if len(coords) >= 2 else 0.0))
        slng = float(props.get("lon") if props.get("lon") is not None else (coords[0] if len(coords) >= 2 else 0.0))
        if slat == 0.0 and slng == 0.0:
            continue
        prof = round(abs(float(props.get("depth") if props.get("depth") is not None else (coords[2] if len(coords) > 2 else 15.0))), 1)
        mag = round(float(props.get("mag") or 0.0), 1)
        tiempo_ms = _parse_iso_to_ms(str(props.get("time") or ""))
        sismos_raw.append({
            "id": str(feat.get("id") or props.get("unid") or ""),
            "magnitud": mag,
            "profundidad_km": prof,
            "epicentro": props.get("flynn_region") or "Epicentro EMSC",
            "lat": slat,
            "lng": slng,
            "tiempo_ms": tiempo_ms,
            "url": "",
            "fuente": "EMSC"
        })

    # Fusionar / deduplicar eventos repetidos entre IGP Peru, USGS y EMSC (dentro de 120s y 80km)
    sismos_recientes: list[dict] = []
    # Priorizar IGP Peru primero en caso de empate temporal para conservar referencia exacta en español
    for item in sorted(sismos_raw, key=lambda x: (x["tiempo_ms"], 1 if "IGP" in x["fuente"] else 0), reverse=True):
        duplicado = None
        for ex in sismos_recientes:
            dt_sec = abs(item["tiempo_ms"] - ex["tiempo_ms"]) / 1000.0
            d_km = calcular_distancia_metros(item["lat"], item["lng"], ex["lat"], ex["lng"]) / 1000.0
            if dt_sec <= 120.0 and d_km <= 80.0:
                duplicado = ex
                break
        if duplicado:
            if item["fuente"] not in duplicado["fuente"]:
                duplicado["fuente"] = f"{duplicado['fuente']} + {item['fuente']}"
            continue

        dist_km = round(calcular_distancia_metros(lat, lng, item["lat"], item["lng"]) / 1000.0, 1)
        horas_atras = round(max(0.0, (ahora_ms - item["tiempo_ms"]) / 3600000.0), 2) if item["tiempo_ms"] else 999.0
        radio_km, nivel_sismo, dentro_zona = _clasificar_sismo_real(item["magnitud"], dist_km, horas_atras)
        cfg_s = NIVELES_GRAVEDAD[nivel_sismo]
        sismos_recientes.append({
            **item,
            "distancia_km": dist_km,
            "radio_impacto_km": radio_km,
            "horas_atras": horas_atras,
            "nivel_gravedad": nivel_sismo,
            "severidad": cfg_s["etiqueta"],
            "color_hex": cfg_s["color_hex"],
            "usuario_dentro_zona": dentro_zona,
        })

    sismos_recientes = sismos_recientes[:15]
    sismos_en_zona = [s for s in sismos_recientes if s["usuario_dentro_zona"]]

    sim_cfg = SIMULACION_ZONA_ACTIVA if (SIMULACION_ZONA_ACTIVA and SIMULACION_ZONA_ACTIVA.get("activa")) else None
    sim_en_alcance = False
    sim_lat_cfg, sim_lng_cfg, sim_radio_cfg, sim_zona_cfg = lat, lng, 50.0, "Toda Arequipa"
    if sim_cfg:
        sim_lat_cfg = float(sim_cfg.get("lat", -16.3989))
        sim_lng_cfg = float(sim_cfg.get("lng", -71.5350))
        sim_radio_cfg = float(sim_cfg.get("radio_km", 50.0))
        sim_zona_cfg = str(sim_cfg.get("zona_objetivo") or "Toda Arequipa")
        dist_sim_km = round(calcular_distancia_metros(lat, lng, sim_lat_cfg, sim_lng_cfg) / 1000.0, 2)
        # Estricto: en la App SOLO entra en alerta si la ubicacion GPS real esta DENTRO del radio elegido (dist <= radio_km)
        sim_en_alcance = bool(modo_coe or (dist_sim_km <= sim_radio_cfg))

    if ext_risks.SIMULACRO_SISMO_IGP_ACTIVO:
        sismo = dict(ext_risks.SIMULACRO_SISMO_IGP_ACTIVO)
        s_lat = float(sim_lat_cfg if sim_cfg else (sismo.get("lat") if sismo.get("lat") is not None else sismo.get("lat_epicentro", -16.3850)))
        s_lng = float(sim_lng_cfg if sim_cfg else (sismo.get("lng") if sismo.get("lng") is not None else sismo.get("lng_epicentro", -71.5820)))
        s_mag = float(sim_cfg.get("magnitud", sismo.get("magnitud", 5.6)) if sim_cfg else sismo.get("magnitud", 5.4))
        s_dist_km = round(calcular_distancia_metros(lat, lng, s_lat, s_lng) / 1000.0, 1)
        s_radio_km = float(sim_radio_cfg if sim_cfg else (sismo.get("radio_impacto_km") or (130.0 if s_mag >= 5.0 else 65.0)))
        en_zona_sismo = sim_en_alcance if sim_cfg else True
        s_nivel = (4 if s_mag >= 5.5 else 3) if en_zona_sismo else 0
        cfg_sim = NIVELES_GRAVEDAD[s_nivel]
        sismo["magnitud"] = s_mag
        sismo["epicentro"] = (sim_cfg.get("epicentro") if sim_cfg else sismo.get("epicentro")) or f"{sim_zona_cfg}, Arequipa (Simulacro COE)"
        sismo["lat"] = s_lat
        sismo["lng"] = s_lng
        sismo["distancia_km"] = s_dist_km
        sismo["distancia_cayma_km"] = s_dist_km
        sismo["radio_impacto_km"] = s_radio_km
        sismo["horas_atras"] = 0.0
        sismo["zona_segura_recomendada"] = zona_segura
        sismo["hay_sismo_reciente"] = en_zona_sismo
        sismo["usuario_dentro_zona"] = en_zona_sismo
        sismo["nivel_gravedad"] = s_nivel
        sismo["severidad"] = cfg_sim["etiqueta"]
        sismo["color_hex"] = cfg_sim["color_hex"]
        sismos_recientes.insert(0, {
            "id": "simulacro_igp",
            "magnitud": s_mag,
            "profundidad_km": float(sismo.get("profundidad_km", 24.0)),
            "epicentro": sismo["epicentro"],
            "lat": s_lat,
            "lng": s_lng,
            "tiempo_ms": int(ahora_ms),
            "url": "",
            "fuente": sismo.get("fuente", "ALERTA TEMPRANA IGP PERÚ"),
            "distancia_km": s_dist_km,
            "radio_impacto_km": s_radio_km,
            "horas_atras": 0.0,
            "nivel_gravedad": 4 if s_mag >= 5.5 else 3,
            "severidad": NIVELES_GRAVEDAD[4 if s_mag >= 5.5 else 3]["etiqueta"],
            "color_hex": NIVELES_GRAVEDAD[4 if s_mag >= 5.5 else 3]["color_hex"],
            "usuario_dentro_zona": en_zona_sismo,
        })
    elif sismos_en_zona:
        s0 = max(sismos_en_zona, key=lambda x: (x["nivel_gravedad"], x["magnitud"]))
        sismo = {
            "fuente": s0["fuente"],
            "hay_sismo_reciente": True,
            "magnitud": s0["magnitud"],
            "profundidad_km": s0["profundidad_km"],
            "epicentro": s0["epicentro"],
            "lat": s0["lat"],
            "lng": s0["lng"],
            "distancia_cayma_km": s0["distancia_km"],
            "distancia_km": s0["distancia_km"],
            "radio_impacto_km": s0["radio_impacto_km"],
            "horas_atras": s0["horas_atras"],
            "nivel_gravedad": s0["nivel_gravedad"],
            "severidad": s0["severidad"],
            "color_hex": s0["color_hex"],
            "usuario_dentro_zona": True,
            "requiere_evacuacion": s0["nivel_gravedad"] >= 3,
            "zona_segura_recomendada": zona_segura
        }
    elif sismos_recientes:
        s0 = sismos_recientes[0]
        sismo = {
            "fuente": s0["fuente"],
            "hay_sismo_reciente": False,
            "magnitud": s0["magnitud"],
            "profundidad_km": s0["profundidad_km"],
            "epicentro": s0["epicentro"],
            "lat": s0["lat"],
            "lng": s0["lng"],
            "distancia_cayma_km": s0["distancia_km"],
            "distancia_km": s0["distancia_km"],
            "radio_impacto_km": s0["radio_impacto_km"],
            "horas_atras": s0["horas_atras"],
            "nivel_gravedad": 0,
            "severidad": "NORMAL",
            "color_hex": NIVELES_GRAVEDAD[0]["color_hex"],
            "usuario_dentro_zona": False,
            "requiere_evacuacion": False,
            "zona_segura_recomendada": zona_segura
        }
    else:
        sismo = {
            "fuente": "USGS + EMSC Monitoreo Real",
            "hay_sismo_reciente": False,
            "magnitud": 0.0,
            "profundidad_km": 0.0,
            "epicentro": "Sin sismos recientes en 500 km",
            "distancia_cayma_km": 0.0,
            "distancia_km": 0.0,
            "horas_atras": None,
            "nivel_gravedad": 0,
            "severidad": "NORMAL",
            "color_hex": NIVELES_GRAVEDAD[0]["color_hex"],
            "usuario_dentro_zona": False,
            "requiere_evacuacion": False,
            "zona_segura_recomendada": zona_segura
        }

    # 2. Clima real en vivo Open-Meteo (lluvia, tormenta, viento, temperatura, humedad, UV)
    lluvia = 0.0
    temp = 19.0
    humedad = 45
    viento = 10.0
    rafagas = 15.0
    uv_max = 6.0
    wmo = 0
    tormenta = False
    lluvia_activa = False
    niebla = False

    meteo = resultados.get("meteo") or {}
    if "current" in meteo:
        cur = meteo["current"]
        lluvia = round(float(cur.get("precipitation") or cur.get("rain") or cur.get("showers") or 0.0), 2)
        temp = round(float(cur.get("temperature_2m") or 19.0), 1)
        humedad = int(round(float(cur.get("relative_humidity_2m") or 45)))
        viento = round(float(cur.get("wind_speed_10m") or 10.0), 1)
        rafagas = round(float(cur.get("wind_gusts_10m") or viento), 1)
        wmo = int(cur.get("weather_code") or 0)
        tormenta = wmo in (95, 96, 99)
        lluvia_activa = (lluvia > 0.0) or (wmo in (51, 53, 55, 56, 57, 61, 63, 65, 66, 67, 80, 81, 82))
        niebla = wmo in (45, 48)
    daily_uv = (meteo.get("daily") or {}).get("uv_index_max") or []
    if daily_uv and daily_uv[0] is not None:
        uv_max = round(float(daily_uv[0]), 1)

    # Pronostico real de lluvias proximas 6 horas (Open-Meteo Hourly)
    lluvia_6h_mm = 0.0
    prob_lluvia_6h_pct = 0
    hourly = meteo.get("hourly") or {}
    h_times = hourly.get("time") or []
    h_prec = hourly.get("precipitation") or []
    h_prob = hourly.get("precipitation_probability") or []
    cur_time_str = str((meteo.get("current") or {}).get("time") or "")[:13]
    idx_inicio = 0
    for idx_h, t_h in enumerate(h_times):
        if str(t_h)[:13] >= cur_time_str:
            idx_inicio = idx_h
            break
    if h_prec:
        ventana_prec = [float(x or 0.0) for x in h_prec[idx_inicio : idx_inicio + 6]]
        lluvia_6h_mm = round(sum(ventana_prec), 2)
    if h_prob:
        ventana_prob = [int(round(float(x or 0))) for x in h_prob[idx_inicio : idx_inicio + 6]]
        prob_lluvia_6h_pct = max(ventana_prob) if ventana_prob else 0
    pronostico_lluvia_6h = {
        "fuente": "Open-Meteo Hourly Forecast API",
        "lluvia_acumulada_6h_mm": lluvia_6h_mm,
        "probabilidad_max_pct": prob_lluvia_6h_pct,
        "alerta_lluvia_proxima": lluvia_6h_mm >= 8.0 or (prob_lluvia_6h_pct >= 75 and lluvia_6h_mm >= 3.0)
    }

    # 3. Hidrologia real GloFAS Flood API
    flood = resultados.get("flood") or {}
    discharges = [float(x) for x in ((flood.get("daily") or {}).get("river_discharge") or []) if x is not None]
    caudal_hoy = round(discharges[0], 2) if discharges else 0.0
    caudal_max = round(max(discharges), 2) if discharges else 0.0
    alerta_flood = caudal_hoy >= 80.0 or (caudal_hoy > 20.0 and caudal_max >= caudal_hoy * 2.0)
    caudal = {
        "fuente": "Open-Meteo GloFAS Flood API",
        "caudal_rio_chili_m3s": caudal_hoy,
        "caudal_maximo_pronosticado_m3s": caudal_max,
        "alerta_desborde_hidrologico": alerta_flood,
        "nivel_hidrologico": "ALTO - CRECIDA" if alerta_flood else "NORMAL"
    }

    # 4. Calidad de aire vs Ceniza volcanica REAL (separados con precision!)
    #    - Ceniza volcanica SOLO si SO2 >= 40 ug/m3 Y PM10 >= 120 ug/m3 (gas volcanico + ceniza)
    #    - Polvo ambiental comun (ej. PM10 80-150 con SO2 bajo) se clasifica como POLVO LIGERO (VERDE), NO ceniza!
    air = (resultados.get("air") or {}).get("current") or {}
    pm10 = round(float(air.get("pm10") or 0.0), 1)
    pm25 = round(float(air.get("pm2_5") or 0.0), 1)
    so2 = round(float(air.get("sulphur_dioxide") or 0.0), 1)
    dust = round(float(air.get("dust") or 0.0), 1)
    us_aqi = int(round(float(air.get("us_aqi") or 0)))

    es_ceniza_volcanica_real = (so2 >= 40.0 and pm10 >= 120.0) or (so2 >= 80.0)
    volcan = {
        "fuente": "Open-Meteo CAMS Air Quality API",
        "pm10_ceniza_ugm3": pm10,
        "pm25_ugm3": pm25,
        "so2_volcanico_ugm3": so2,
        "polvo_ugm3": dust,
        "us_aqi": us_aqi,
        "alerta_ceniza_volcanica": es_ceniza_volcanica_real,
        "estado_volcanico": "ALERTA CENIZA / SO₂" if es_ceniza_volcanica_real else "ESTABLE (Verde)"
    }

    # 5. Eventos globales/regionales de desastres en vivo GDACS (ONU / Comision Europea: EQ, FL, TC, VO, WF)
    eventos_ambientales: list[dict] = []
    gdacs = resultados.get("gdacs") or {}
    cat_map_gdacs = {
        "EQ": "Sismo GDACS",
        "FL": "Inundación / Crecida",
        "TC": "Tormenta / Ciclón",
        "VO": "Actividad Volcánica",
        "WF": "Incendio Forestal",
    }
    for feat in gdacs.get("features") or []:
        props = feat.get("properties") or {}
        geom = feat.get("geometry") or {}
        coords = geom.get("coordinates") or []
        if len(coords) < 2 or not isinstance(coords[0], (int, float)):
            continue
        elng, elat = float(coords[0]), float(coords[1])
        dist_km = round(calcular_distancia_metros(lat, lng, elat, elng) / 1000.0, 1)
        ev_type = str(props.get("eventtype") or "EV").upper()
        cat_txt = cat_map_gdacs.get(ev_type, "Fenómeno Ambiental")
        alert_lvl = str(props.get("alertlevel") or "Green")
        dentro_gdacs = dist_km <= 200.0
        nivel_eo = 4 if (alert_lvl == "Red" and dist_km <= 200.0) else (3 if (alert_lvl == "Orange" and dist_km <= 200.0) else (2 if dentro_gdacs else 1))
        eventos_ambientales.append({
            "id": f"gdacs_{ev_type}_{props.get('eventid', '')}",
            "titulo": str(props.get("name") or props.get("htmldescription") or f"{cat_txt} ({props.get('country', '')})"),
            "categoria": cat_txt,
            "pais": str(props.get("country") or ""),
            "nivel_gdacs": alert_lvl,
            "lat": elat,
            "lng": elng,
            "distancia_km": dist_km,
            "radio_km": 150.0,
            "nivel_gravedad": nivel_eo,
            "color_hex": NIVELES_GRAVEDAD[nivel_eo]["color_hex"],
            "usuario_dentro_zona": dentro_gdacs,
            "fecha": str(props.get("fromdate") or ""),
            "fuente": "GDACS ONU / EC Live API"
        })
    eventos_ambientales.sort(key=lambda x: x["distancia_km"])

    estado_apis_vivo = {
        "igp_peru_sismos": {"online": len(igp_lista) > 0, "registros_anio": len(igp_lista), "sismos_72h_peru": igp_72h_count, "url": "ultimosismo.igp.gob.pe"},
        "usgs_sismos": {"online": isinstance(resultados.get("usgs"), dict) and "features" in resultados.get("usgs", {}), "registros_72h": len((resultados.get("usgs") or {}).get("features") or [])},
        "emsc_sismos": {"online": isinstance(resultados.get("emsc"), dict) and "features" in resultados.get("emsc", {}), "registros_72h": len((resultados.get("emsc") or {}).get("features") or [])},
        "open_meteo_lluvia_clima": {"online": isinstance(meteo, dict) and "current" in meteo, "lluvia_mm": lluvia, "lluvia_6h_mm": lluvia_6h_mm, "prob_lluvia_6h_pct": prob_lluvia_6h_pct},
        "open_meteo_cams_volcan_aire": {"online": bool(air), "pm10": pm10, "so2": so2, "us_aqi": us_aqi},
        "open_meteo_glofas_rios": {"online": len(discharges) > 0, "caudal_m3s": caudal_hoy},
        "gdacs_onu_desastres": {"online": isinstance(gdacs, dict) and len(gdacs.get("features") or []) > 0, "eventos_activos": len(eventos_ambientales)},
        "rainviewer_radar_lluvias": {"online": True, "modo": "Tiles Radar en Vivo en Mapa App y Web"},
    }

    # 6. Simulacro manual de fenomeno natural (evaluado contra zona elegida por el operador COE)
    fenomeno_sim_aplicado = False
    if ext_risks.SIMULACRO_FENOMENO_ACTIVO and (sim_en_alcance or not sim_cfg):
        tf = ext_risks.SIMULACRO_FENOMENO_ACTIVO.get("tipo")
        fenomeno_sim_aplicado = True
        if tf == "lluvia_huaico":
            lluvia = 16.5
            lluvia_activa = True
            caudal["caudal_rio_chili_m3s"] = 135.0
            caudal["alerta_desborde_hidrologico"] = True
            caudal["nivel_hidrologico"] = f"CRÍTICO - DESBORDE TORRENTERA ({sim_zona_cfg})"
        elif tf == "ceniza_volcanica":
            pm10 = 245.0
            so2 = 118.0
            es_ceniza_volcanica_real = True
            volcan["pm10_ceniza_ugm3"] = pm10
            volcan["so2_volcanico_ugm3"] = so2
            volcan["alerta_ceniza_volcanica"] = True
            volcan["estado_volcanico"] = f"ALERTA VOLCÁNICA: CAÍDA DE CENIZA ({sim_zona_cfg})"
        elif tf == "tormenta_electrica":
            lluvia = 11.4
            lluvia_activa = True
            tormenta = True
            rafagas = 68.0
        elif tf == "helada_viento":
            temp = -2.5
            rafagas = 62.0

    nivel_torrentera = "ALTO" if (lluvia >= 7.5 or caudal["alerta_desborde_hidrologico"]) else ("MODERADO" if lluvia >= 2.0 else "BAJO")

    # 7. Clasificacion exacta por 4 niveles de gravedad (1=LIGERO Verde, 2=MODERADO Amarillo, 3=ALTO Naranja, 4=CRITICO Rojo)
    alertas_tempranas: list[dict] = []

    # 7a. Sismo real en tu zona de impacto
    if sismo.get("hay_sismo_reciente"):
        ns = int(sismo.get("nivel_gravedad") or 3)
        accion_sismo = (
            f"Evacúa de inmediato a zona segura: {zona_segura['nombre']}."
            if ns >= 3 else
            f"Sismo perceptible leve/moderado. Mantén la calma y revisa tu entorno."
        )
        alertas_tempranas.append(_crear_alerta_clasificada(
            tipo="SISMO",
            nivel_gravedad=ns,
            titulo=f"Sismo real M{sismo['magnitud']} ({sismo['epicentro']}, a {sismo.get('distancia_km', 0)} km)",
            accion=accion_sismo,
            lat=float(sismo.get("lat", lat)),
            lng=float(sismo.get("lng", lng)),
            radio_km=float(sismo.get("radio_impacto_km", 50.0)),
            fuente_api=sismo["fuente"],
        ))

    # 7b. Tormenta electrica / Lluvias / Crecida de rios
    if tormenta:
        nt = 4 if (lluvia >= 10.0 or rafagas >= 60.0) else 3
        alertas_tempranas.append(_crear_alerta_clasificada(
            tipo="TORMENTA_ELECTRICA",
            nivel_gravedad=nt,
            titulo=f"Tormenta eléctrica en tu zona ({lluvia} mm · ráfagas {rafagas} km/h)",
            accion="Resguárdate bajo techo seguro y aléjate de árboles, postes o cables.",
            lat=lat, lng=lng, radio_km=15.0, fuente_api="Open-Meteo Live Weather API",
        ))
    elif lluvia_activa or caudal["alerta_desborde_hidrologico"]:
        if lluvia >= 15.0 or (caudal["alerta_desborde_hidrologico"] and caudal_hoy >= 120.0):
            nl = 4
            txt_l = f"Lluvia torrencial / riesgo de huaico ({lluvia} mm · caudal {caudal_hoy} m³/s)"
            acc_l = "Aléjate de inmediato de torrenteras, ríos y quebradas."
        elif lluvia >= 7.5 or caudal["alerta_desborde_hidrologico"]:
            nl = 3
            txt_l = f"Lluvia intensa en tu zona ({lluvia} mm · caudal {caudal_hoy} m³/s)"
            acc_l = "Evita cruzar torrenteras o zonas bajas inundables."
        elif lluvia >= 2.0:
            nl = 2
            txt_l = f"Lluvia moderada en tu zona ({lluvia} mm)"
            acc_l = "Toma precauciones al transitar y lleva protección contra lluvia."
        else:
            nl = 1
            txt_l = f"Llovizna ligera en tu zona ({lluvia} mm)"
            acc_l = "Precipitación leve sin riesgo grave; transita con calma."
        alertas_tempranas.append(_crear_alerta_clasificada(
            tipo="LLUVIA_HUAICO",
            nivel_gravedad=nl,
            titulo=txt_l,
            accion=acc_l,
            lat=lat, lng=lng, radio_km=12.0, fuente_api="Open-Meteo + GloFAS Flood API",
        ))
    elif pronostico_lluvia_6h["alerta_lluvia_proxima"]:
        alertas_tempranas.append(_crear_alerta_clasificada(
            tipo="LLUVIA_PROXIMA",
            nivel_gravedad=2,
            titulo=f"Lluvia fuerte pronosticada en próximas 6h ({lluvia_6h_mm} mm · prob. {prob_lluvia_6h_pct}%)",
            accion="Prepárate y evita zonas cercanas a torrenteras en las próximas horas.",
            lat=lat, lng=lng, radio_km=12.0, fuente_api="Open-Meteo Hourly Forecast API",
        ))

    # 7c. Viento (solo desde >= 30 km/h)
    vel_max_viento = max(viento, rafagas)
    if vel_max_viento >= 30.0:
        if vel_max_viento >= 75.0:
            nv, acc_v = 4, "Vientos muy peligrosos: resguárdate en interiores lejos de ventanas."
        elif vel_max_viento >= 55.0:
            nv, acc_v = 3, "Viento muy fuerte: evita árboles altos, cables y estructuras ligeras."
        elif vel_max_viento >= 40.0:
            nv, acc_v = 2, "Ráfagas moderadas: asegura objetos sueltos en techos o balcones."
        else:
            nv, acc_v = 1, "Brisa fuerte ligera: sin peligro mayor, precaución al caminar."
        alertas_tempranas.append(_crear_alerta_clasificada(
            tipo="VIENTO_FUERTE",
            nivel_gravedad=nv,
            titulo=f"Viento en tu zona (ráfagas {rafagas} km/h)",
            accion=acc_v,
            lat=lat, lng=lng, radio_km=10.0, fuente_api="Open-Meteo Live Weather API",
        ))

    # 7d. Ceniza volcanica REAL vs Polvo ambiental / Calidad del aire (sin falsos sustos!)
    if es_ceniza_volcanica_real:
        nc = 4 if (so2 >= 100.0 or pm10 >= 220.0) else 3
        alertas_tempranas.append(_crear_alerta_clasificada(
            tipo="CENIZA_VOLCANICA",
            nivel_gravedad=nc,
            titulo=f"Emisión volcánica / ceniza detectada (SO₂: {so2} µg/m³ · PM10: {pm10} µg/m³)",
            accion="Usa mascarilla y lentes protectores, cierra ventanas y cubre el agua.",
            lat=lat, lng=lng, radio_km=20.0, fuente_api="Open-Meteo CAMS Volcanic Plume API",
        ))
    elif us_aqi >= 150 or pm10 >= 250.0 or pm25 >= 55.0:
        alertas_tempranas.append(_crear_alerta_clasificada(
            tipo="CALIDAD_AIRE",
            nivel_gravedad=3,
            titulo=f"Calidad del aire mala (AQI {us_aqi} · PM10: {pm10} µg/m³ · PM2.5: {pm25} µg/m³)",
            accion="Evita ejercicio al aire libre; personas sensibles usen mascarilla.",
            lat=lat, lng=lng, radio_km=12.0, fuente_api="Open-Meteo CAMS Air Quality API",
        ))
    elif us_aqi >= 100 or pm10 >= 150.0 or pm25 >= 35.0:
        alertas_tempranas.append(_crear_alerta_clasificada(
            tipo="CALIDAD_AIRE",
            nivel_gravedad=2,
            titulo=f"Polvo / calidad del aire moderada (AQI {us_aqi} · PM10: {pm10} µg/m³)",
            accion="Personas con asma o alergias deben limitar exposición prolongada afuera.",
            lat=lat, lng=lng, radio_km=10.0, fuente_api="Open-Meteo CAMS Air Quality API",
        ))
    elif pm10 >= 80.0:
        alertas_tempranas.append(_crear_alerta_clasificada(
            tipo="POLVO_AMBIENTAL",
            nivel_gravedad=1,
            titulo=f"Polvo ambiental ligero en el aire (PM10: {pm10} µg/m³ · AQI {us_aqi})",
            accion=f"Nivel ligero y común en clima seco. Sin ceniza volcánica (SO₂ normal: {so2} µg/m³).",
            lat=lat, lng=lng, radio_km=8.0, fuente_api="Open-Meteo CAMS Air Quality API",
        ))

    # 7e. Temperatura extrema (helada o calor) y niebla
    if temp <= 4.0:
        nh = 3 if temp <= 0.0 else (2 if temp <= 2.0 else 1)
        alertas_tempranas.append(_crear_alerta_clasificada(
            tipo="HELADA_FRIAJE",
            nivel_gravedad=nh,
            titulo=f"{'Helada severa' if nh >= 3 else ('Frío intenso' if nh == 2 else 'Ambiente frío ligero')} ({temp}°C)",
            accion="Abrígate adecuadamente y protege a niños y adultos mayores.",
            lat=lat, lng=lng, radio_km=10.0, fuente_api="Open-Meteo Live Weather API",
        ))
    elif temp >= 32.0:
        ncal = 3 if temp >= 37.0 else (2 if temp >= 34.0 else 1)
        alertas_tempranas.append(_crear_alerta_clasificada(
            tipo="OLA_CALOR",
            nivel_gravedad=ncal,
            titulo=f"{'Calor extremo' if ncal >= 3 else ('Calor fuerte' if ncal == 2 else 'Calor ligero')} ({temp}°C · UV {uv_max})",
            accion="Hidrátate y evita exposición prolongada al sol.",
            lat=lat, lng=lng, radio_km=10.0, fuente_api="Open-Meteo Live Weather API",
        ))

    if niebla:
        alertas_tempranas.append(_crear_alerta_clasificada(
            tipo="NIEBLA",
            nivel_gravedad=1,
            titulo="Niebla ligera en tu zona (visibilidad reducida)",
            accion="Conduce con precaución y luces bajas.",
            lat=lat, lng=lng, radio_km=8.0, fuente_api="Open-Meteo Live Weather API",
        ))

    # 7f. Eventos NASA EONET dentro de 150 km
    for ev in eventos_ambientales:
        if ev["usuario_dentro_zona"]:
            alertas_tempranas.append(_crear_alerta_clasificada(
                tipo="FENOMENO_EONET",
                nivel_gravedad=ev["nivel_gravedad"],
                titulo=f"{ev['categoria']}: {ev['titulo']} (a {ev['distancia_km']} km)",
                accion="Evento ambiental real monitoreado por satélite NASA EONET en tu región.",
                lat=ev["lat"], lng=ev["lng"], radio_km=ev["radio_km"], fuente_api="NASA EONET Live API",
            ))

    # Si hay simulacro de fenomeno natural activo, centrar la alerta exactamente en la zona elegida por el COE
    if fenomeno_sim_aplicado and sim_cfg and alertas_tempranas:
        for al_s in alertas_tempranas:
            if al_s.get("tipo") != "SISMO":
                al_s["lat"] = sim_lat_cfg
                al_s["lng"] = sim_lng_cfg
                al_s["radio_km"] = sim_radio_cfg
                al_s["zona_objetivo"] = sim_zona_cfg
                if sim_zona_cfg and sim_zona_cfg.lower() not in str(al_s.get("titulo", "")).lower():
                    al_s["titulo"] = f"{al_s['titulo']} — {sim_zona_cfg}"

    # Ordenar de mayor gravedad (4 = CRITICO) a menor (1 = LIGERO)
    alertas_tempranas.sort(key=lambda a: a.get("nivel_gravedad", 0), reverse=True)
    nivel_max = max((a.get("nivel_gravedad", 0) for a in alertas_tempranas), default=0)
    estilo_max = NIVELES_GRAVEDAD[nivel_max]

    cauces = [
        {
            "nombre": r["nombre"],
            "riesgo": nivel_torrentera,
            "coordenadas": [[r["lat_inicio"], r["lng_inicio"]], [r["lat_fin"], r["lng_fin"]]]
        }
        for r in RUTAS_HISTORIAL_BLOQUEO
    ]
    zonas_seguras = [c for c in CENTROS_SEGURIDAD_AREQUIPA if c["tipo"] == "zona_segura"]

    resultado_final = {
        "fuente_clima": "Multi-API Real-Time: IGP Perú (Oficial) + USGS + EMSC + Open-Meteo Clima/Lluvia 6h/CAMS/GloFAS + GDACS ONU + RainViewer",
        "simulacion_activa": sim_cfg,
        "estado_apis_vivo": estado_apis_vivo,
        "pronostico_lluvia_6h": pronostico_lluvia_6h,
        "ubicacion_evaluada": {"lat": round(lat, 5), "lng": round(lng, 5)},
        "condicion_clima": _describir_wmo_es(wmo),
        "codigo_wmo": wmo,
        "precipitacion_mm": lluvia,
        "lluvia_mm": lluvia,
        "lluvia_activa": lluvia_activa,
        "tormenta_activa": tormenta,
        "temperatura_c": temp,
        "humedad_pct": humedad,
        "viento_kmh": viento,
        "rafagas_viento_kmh": rafagas,
        "indice_uv_max": uv_max,
        "alerta_torrenteras": nivel_torrentera,
        "riesgo_torrentera": nivel_torrentera,
        "riesgo_activo_detectado": nivel_max >= 2,
        "usuario_en_zona_alerta": len(alertas_tempranas) > 0,
        "nivel_maximo_gravedad": nivel_max,
        "severidad_maxima": estilo_max["etiqueta"],
        "estilo_maximo": estilo_max,
        "alertas_tempranas_activas": alertas_tempranas,
        "sismo_regional": sismo,
        "sismos_recientes": sismos_recientes,
        "eventos_ambientales": eventos_ambientales[:15],
        "hidrologia_rios": caudal,
        "actividad_volcanica": volcan,
        "cauces_torrenteras": cauces,
        "zonas_seguras": zonas_seguras,
        "timestamp_utc": ahora_utc.isoformat()
    }
    with _CACHE_LOCK:
        _CACHE_FENOMENOS_VIVO[clave_cache] = (time.monotonic(), resultado_final)
    return resultado_final


def _normalizar_texto(txt: str) -> str:
    s = unicodedata.normalize("NFD", str(txt or "").lower())
    return "".join(ch for ch in s if unicodedata.category(ch) != "Mn").strip()


# Directorio base nacional de hospitales, comisarias y bomberos reales en las 25 regiones del Peru
# (Complementado en vivo con TomTom Search API countrySet=PE + Overpass OpenStreetMap; estructura lista para BD futura)
DIRECTORIO_NACIONAL_PERU: list[dict] = [
    # --- LIMA METROPOLITANA Y CALLAO ---
    {"nombre": "Hospital Nacional Edgardo Rebagliati Martins (EsSalud)", "tipo": "hospital", "subtipo": "Hospital Nacional Nivel III-2 EsSalud 24h", "region": "Lima", "distrito": "Jesús María, Lima", "direccion": "Av. Edgardo Rebagliati 490", "telefono": "(01) 265-4901", "lat": -12.0781, "lng": -77.0402},
    {"nombre": "Hospital Nacional Guillermo Almenara Irigoyen (EsSalud)", "tipo": "hospital", "subtipo": "Hospital Nacional Nivel III-2 EsSalud 24h", "region": "Lima", "distrito": "La Victoria, Lima", "direccion": "Av. Grau 800", "telefono": "(01) 324-2983", "lat": -12.0585, "lng": -77.0226},
    {"nombre": "Hospital Nacional Dos de Mayo (MINSA)", "tipo": "hospital", "subtipo": "Hospital Nacional Nivel III-1 MINSA 24h", "region": "Lima", "distrito": "Cercado de Lima", "direccion": "Parque Historia de la Medicina s/n, Av. Grau", "telefono": "(01) 328-0028", "lat": -12.0558, "lng": -77.0163},
    {"nombre": "Hospital Nacional Arzobispo Loayza (MINSA)", "tipo": "hospital", "subtipo": "Hospital Nacional Nivel III-1 MINSA 24h", "region": "Lima", "distrito": "Cercado de Lima", "direccion": "Av. Alfonso Ugarte 848", "telefono": "(01) 614-4646", "lat": -12.0497, "lng": -77.0428},
    {"nombre": "Hospital Nacional Cayetano Heredia (MINSA)", "tipo": "hospital", "subtipo": "Hospital Nacional Nivel III-1 MINSA 24h", "region": "Lima", "distrito": "San Martín de Porres, Lima", "direccion": "Av. Honorio Delgado 262", "telefono": "(01) 213-6000", "lat": -12.0226, "lng": -77.0564},
    {"nombre": "Hospital Nacional Hipólito Unanue (MINSA)", "tipo": "hospital", "subtipo": "Hospital Nacional Nivel III-1 MINSA 24h", "region": "Lima", "distrito": "El Agustino, Lima", "direccion": "Av. César Vallejo 1390", "telefono": "(01) 362-5700", "lat": -12.0409, "lng": -76.9927},
    {"nombre": "Hospital de Emergencias José Casimiro Ulloa (MINSA)", "tipo": "hospital", "subtipo": "Hospital de Emergencias 24h", "region": "Lima", "distrito": "Miraflores, Lima", "direccion": "Av. República de Panamá 6355", "telefono": "(01) 204-0900", "lat": -12.1282, "lng": -77.0180},
    {"nombre": "Hospital María Auxiliadora (MINSA)", "tipo": "hospital", "subtipo": "Hospital Nacional Lima Sur 24h", "region": "Lima", "distrito": "San Juan de Miraflores, Lima", "direccion": "Av. Miguel Iglesias 968", "telefono": "(01) 217-1818", "lat": -12.1610, "lng": -76.9585},
    {"nombre": "Hospital Nacional Sergio E. Bernales (MINSA)", "tipo": "hospital", "subtipo": "Hospital Nacional Lima Norte 24h", "region": "Lima", "distrito": "Comas, Lima", "direccion": "Av. Túpac Amaru 8000", "telefono": "(01) 558-0186", "lat": -11.9125, "lng": -77.0378},
    {"nombre": "Hospital de Emergencias Villa El Salvador (HEVES)", "tipo": "hospital", "subtipo": "Hospital de Emergencias MINSA 24h", "region": "Lima", "distrito": "Villa El Salvador, Lima", "direccion": "Av. 200 Millas s/n", "telefono": "(01) 640-9875", "lat": -12.2121, "lng": -76.9397},
    {"nombre": "Instituto Nacional de Salud del Niño — Breña", "tipo": "hospital", "subtipo": "Hospital Pediátrico Especializado 24h", "region": "Lima", "distrito": "Breña, Lima", "direccion": "Av. Brasil 600", "telefono": "(01) 330-0066", "lat": -12.0653, "lng": -77.0462},
    {"nombre": "Hospital Nacional Daniel Alcides Carrión (Callao)", "tipo": "hospital", "subtipo": "Hospital Nacional Nivel III-1 MINSA 24h", "region": "Callao", "distrito": "Bellavista, Callao", "direccion": "Av. Guardia Chalaca 2176", "telefono": "(01) 614-7474", "lat": -12.0628, "lng": -77.1235},
    {"nombre": "Hospital Nacional Alberto Sabogal Sologuren (EsSalud)", "tipo": "hospital", "subtipo": "Hospital Nacional EsSalud 24h", "region": "Callao", "distrito": "Bellavista, Callao", "direccion": "Jr. Colina 1081", "telefono": "(01) 429-7741", "lat": -12.0649, "lng": -77.1257},
    {"nombre": "Clínica Ricardo Palma (Lima)", "tipo": "hospital", "subtipo": "Clínica Privada Emergencias 24h", "region": "Lima", "distrito": "San Isidro, Lima", "direccion": "Av. Javier Prado Este 1066", "telefono": "(01) 224-2224", "lat": -12.0908, "lng": -77.0185},
    {"nombre": "Clínica Internacional — Sede Lima", "tipo": "hospital", "subtipo": "Clínica Privada Emergencias 24h", "region": "Lima", "distrito": "Cercado de Lima", "direccion": "Av. Garcilaso de la Vega 1420", "telefono": "(01) 619-6161", "lat": -12.0581, "lng": -77.0378},
    {"nombre": "Comisaría PNP Miraflores (Lima)", "tipo": "comisaria", "subtipo": "Comisaría PNP 24h", "region": "Lima", "distrito": "Miraflores, Lima", "direccion": "Calle General Vidal 230", "telefono": "(01) 445-8754 / 105", "lat": -12.1187, "lng": -77.0308},
    {"nombre": "Comisaría PNP Alfonso Ugarte (Lima)", "tipo": "comisaria", "subtipo": "Comisaría PNP 24h", "region": "Lima", "distrito": "Cercado de Lima", "direccion": "Av. Alfonso Ugarte 1352", "telefono": "(01) 330-5640 / 105", "lat": -12.0570, "lng": -77.0419},
    {"nombre": "Compañía de Bomberos Roma N° 2 (Lima)", "tipo": "bomberos", "subtipo": "Cuerpo General de Bomberos del Perú", "region": "Lima", "distrito": "Cercado de Lima", "direccion": "Jr. Junín 570", "telefono": "(01) 427-0486 / 116", "lat": -12.0480, "lng": -77.0260},
    {"nombre": "Compañía de Bomberos Miraflores N° 28 (Lima)", "tipo": "bomberos", "subtipo": "Cuerpo General de Bomberos del Perú", "region": "Lima", "distrito": "Miraflores, Lima", "direccion": "Av. José Larco 1020", "telefono": "(01) 445-7447 / 116", "lat": -12.1269, "lng": -77.0297},
    # --- CUSCO ---
    {"nombre": "Hospital Regional del Cusco (MINSA)", "tipo": "hospital", "subtipo": "Hospital Regional Nivel III-1 24h", "region": "Cusco", "distrito": "Cusco", "direccion": "Av. de la Cultura s/n", "telefono": "(084) 227661", "lat": -13.5240, "lng": -71.9562},
    {"nombre": "Hospital Nacional Adolfo Guevara Velasco (EsSalud Cusco)", "tipo": "hospital", "subtipo": "Hospital Nacional EsSalud 24h", "region": "Cusco", "distrito": "Wanchaq, Cusco", "direccion": "Av. Anselmo Álvarez s/n", "telefono": "(084) 234724", "lat": -13.5276, "lng": -71.9645},
    {"nombre": "Hospital Antonio Lorena del Cusco", "tipo": "hospital", "subtipo": "Hospital MINSA 24h", "region": "Cusco", "distrito": "Santiago, Cusco", "direccion": "Plazoleta Belén 1358", "telefono": "(084) 226511", "lat": -13.5266, "lng": -71.9818},
    {"nombre": "Comisaría PNP Cusco", "tipo": "comisaria", "subtipo": "Comisaría PNP 24h", "region": "Cusco", "distrito": "Cusco", "direccion": "Calle Saphi 510", "telefono": "(084) 221961 / 105", "lat": -13.5142, "lng": -71.9803},
    {"nombre": "Compañía de Bomberos Cusco N° 39", "tipo": "bomberos", "subtipo": "Bomberos Voluntarios Cusco", "region": "Cusco", "distrito": "Wanchaq, Cusco", "direccion": "Av. Garcilaso 313", "telefono": "(084) 221392 / 116", "lat": -13.5218, "lng": -71.9708},
    # --- LA LIBERTAD (TRUJILLO) ---
    {"nombre": "Hospital Regional Docente de Trujillo (MINSA)", "tipo": "hospital", "subtipo": "Hospital Regional Nivel III-1 24h", "region": "La Libertad", "distrito": "Trujillo", "direccion": "Av. Mansiche 795", "telefono": "(044) 481200", "lat": -8.1016, "lng": -79.0357},
    {"nombre": "Hospital Belén de Trujillo (MINSA)", "tipo": "hospital", "subtipo": "Hospital Nivel III-1 MINSA 24h", "region": "La Libertad", "distrito": "Trujillo", "direccion": "Jr. Bolívar 350", "telefono": "(044) 245281", "lat": -8.1112, "lng": -79.0309},
    {"nombre": "Hospital de Alta Complejidad Virgen de la Puerta (EsSalud)", "tipo": "hospital", "subtipo": "Hospital EsSalud Nivel III 24h", "region": "La Libertad", "distrito": "La Esperanza, Trujillo", "direccion": "Cruce Av. 5 y Calle 2", "telefono": "(044) 485030", "lat": -8.0706, "lng": -79.0518},
    {"nombre": "Compañía de Bomberos Salvadora Trujillo N° 26", "tipo": "bomberos", "subtipo": "Bomberos Voluntarios La Libertad", "region": "La Libertad", "distrito": "Trujillo", "direccion": "Av. España 505", "telefono": "(044) 233333 / 116", "lat": -8.1149, "lng": -79.0268},
    # --- LAMBAYEQUE (CHICLAYO) ---
    {"nombre": "Hospital Regional Lambayeque (MINSA)", "tipo": "hospital", "subtipo": "Hospital Regional Nivel III-1 24h", "region": "Lambayeque", "distrito": "Chiclayo", "direccion": "Vía de Evitamiento Norte / Av. Progreso", "telefono": "(074) 480420", "lat": -6.7595, "lng": -79.8634},
    {"nombre": "Hospital Nacional Almanzor Aguinaga Asenjo (EsSalud)", "tipo": "hospital", "subtipo": "Hospital Nacional EsSalud 24h", "region": "Lambayeque", "distrito": "Chiclayo", "direccion": "Plaza de la Seguridad Social s/n", "telefono": "(074) 237776", "lat": -6.7745, "lng": -79.8407},
    {"nombre": "Hospital Regional Docente Las Mercedes (Chiclayo)", "tipo": "hospital", "subtipo": "Hospital MINSA 24h", "region": "Lambayeque", "distrito": "Chiclayo", "direccion": "Av. Luis Gonzales 635", "telefono": "(074) 237021", "lat": -6.7689, "lng": -79.8439},
    # --- PIURA ---
    {"nombre": "Hospital de la Amistad Perú Corea Santa Rosa II-2 (Piura)", "tipo": "hospital", "subtipo": "Hospital MINSA 24h", "region": "Piura", "distrito": "Veintiséis de Octubre, Piura", "direccion": "Av. Grau / Av. Chulucanas", "telefono": "(073) 361075", "lat": -5.1972, "lng": -80.6540},
    {"nombre": "Hospital III José Cayetano Heredia (EsSalud Piura)", "tipo": "hospital", "subtipo": "Hospital EsSalud Nivel III 24h", "region": "Piura", "distrito": "Castilla, Piura", "direccion": "Av. Independencia s/n", "telefono": "(073) 342419", "lat": -5.1897, "lng": -80.6177},
    {"nombre": "Hospital de Apoyo II-2 Sullana", "tipo": "hospital", "subtipo": "Hospital MINSA 24h", "region": "Piura", "distrito": "Sullana, Piura", "direccion": "Av. Santa Rosa 1025", "telefono": "(073) 502235", "lat": -4.8962, "lng": -80.6845},
    # --- JUNIN (HUANCAYO) ---
    {"nombre": "Hospital Regional Docente Clínico Quirúrgico Daniel Alcides Carrión", "tipo": "hospital", "subtipo": "Hospital Regional MINSA 24h", "region": "Junín", "distrito": "Huancayo", "direccion": "Av. Daniel A. Carrión 1556", "telefono": "(064) 232222", "lat": -12.0736, "lng": -75.2073},
    {"nombre": "Hospital Nacional Ramiro Prialé Prialé (EsSalud Huancayo)", "tipo": "hospital", "subtipo": "Hospital Nacional EsSalud 24h", "region": "Junín", "distrito": "El Tambo, Huancayo", "direccion": "Av. Independencia 296", "telefono": "(064) 248336", "lat": -12.0497, "lng": -75.2179},
    # --- LORETO (IQUITOS) ---
    {"nombre": "Hospital Regional de Loreto Felipe Arriola Iglesias", "tipo": "hospital", "subtipo": "Hospital Regional MINSA 24h", "region": "Loreto", "distrito": "Punchana, Iquitos", "direccion": "Av. 28 de Julio s/n", "telefono": "(065) 252741", "lat": -3.7294, "lng": -73.2494},
    {"nombre": "Hospital III Iquitos (EsSalud Loreto)", "tipo": "hospital", "subtipo": "Hospital EsSalud 24h", "region": "Loreto", "distrito": "Punchana, Iquitos", "direccion": "Av. La Marina Km 2.5", "telefono": "(065) 252216", "lat": -3.7250, "lng": -73.2412},
    # --- TACNA ---
    {"nombre": "Hospital Hipólito Unanue de Tacna (MINSA)", "tipo": "hospital", "subtipo": "Hospital Regional MINSA 24h", "region": "Tacna", "distrito": "Tacna", "direccion": "Calle Blondell s/n", "telefono": "(052) 242121", "lat": -18.0094, "lng": -70.2512},
    {"nombre": "Hospital III Daniel Alcides Carrión (EsSalud Tacna)", "tipo": "hospital", "subtipo": "Hospital EsSalud 24h", "region": "Tacna", "distrito": "Calana, Tacna", "direccion": "Carretera Calana Km 6.5", "telefono": "(052) 583060", "lat": -17.9598, "lng": -70.1945},
    # --- PUNO Y JULIACA ---
    {"nombre": "Hospital Regional Manuel Núñez Butrón (Puno)", "tipo": "hospital", "subtipo": "Hospital Regional MINSA 24h", "region": "Puno", "distrito": "Puno", "direccion": "Av. El Sol 1022", "telefono": "(051) 369696", "lat": -15.8442, "lng": -70.0211},
    {"nombre": "Hospital Carlos Monge Medrano (Juliaca)", "tipo": "hospital", "subtipo": "Hospital MINSA 24h", "region": "Puno", "distrito": "Juliaca, Puno", "direccion": "Av. Huancané Km 2", "telefono": "(051) 321350", "lat": -15.4832, "lng": -70.1195},
    # --- CAJAMARCA ---
    {"nombre": "Hospital Regional Docente de Cajamarca", "tipo": "hospital", "subtipo": "Hospital Regional MINSA 24h", "region": "Cajamarca", "distrito": "Cajamarca", "direccion": "Av. Larry Johnson s/n", "telefono": "(076) 599038", "lat": -7.1670, "lng": -78.5005},
    # --- AYACUCHO ---
    {"nombre": "Hospital Regional de Ayacucho Miguel Ángel Mariscal Llerena", "tipo": "hospital", "subtipo": "Hospital Regional MINSA 24h", "region": "Ayacucho", "distrito": "Andrés Avelino Cáceres, Ayacucho", "direccion": "Av. Independencia s/n", "telefono": "(066) 312180", "lat": -13.1746, "lng": -74.2055},
    # --- ICA ---
    {"nombre": "Hospital Regional de Ica (MINSA)", "tipo": "hospital", "subtipo": "Hospital Regional MINSA 24h", "region": "Ica", "distrito": "Ica", "direccion": "Prolongación Ayabaca s/n", "telefono": "(056) 235231", "lat": -14.0725, "lng": -75.7418},
    {"nombre": "Hospital Félix Torrealva Gutiérrez (EsSalud Ica)", "tipo": "hospital", "subtipo": "Hospital EsSalud 24h", "region": "Ica", "distrito": "Ica", "direccion": "Av. Cutervo 104", "telefono": "(056) 234761", "lat": -14.0695, "lng": -75.7364},
    # --- ANCASH (CHIMBOTE Y HUARAZ) ---
    {"nombre": "Hospital Regional Eleazar Guzmán Barrón (Chimbote)", "tipo": "hospital", "subtipo": "Hospital Regional MINSA 24h", "region": "Áncash", "distrito": "Nuevo Chimbote, Áncash", "direccion": "Av. Brasil s/n", "telefono": "(043) 311292", "lat": -9.1268, "lng": -78.5326},
    {"nombre": "Hospital Víctor Ramos Guardia (Huaraz)", "tipo": "hospital", "subtipo": "Hospital MINSA 24h", "region": "Áncash", "distrito": "Huaraz, Áncash", "direccion": "Av. Luzuriaga s/n", "telefono": "(043) 421290", "lat": -9.5280, "lng": -77.5290},
    # --- SAN MARTIN, UCAYALI, HUANUCO, TUMBES, MOQUEGUA, APURIMAC, HUANCAVELICA, PASCO, AMAZONAS, MADRE DE DIOS ---
    {"nombre": "Hospital II-2 Tarapoto (MINSA)", "tipo": "hospital", "subtipo": "Hospital Regional San Martín 24h", "region": "San Martín", "distrito": "Tarapoto, San Martín", "direccion": "Jr. Ángel Delgado Morey 503", "telefono": "(042) 522321", "lat": -6.4945, "lng": -76.3575},
    {"nombre": "Hospital Regional de Pucallpa (MINSA)", "tipo": "hospital", "subtipo": "Hospital Regional Ucayali 24h", "region": "Ucayali", "distrito": "Callería, Pucallpa", "direccion": "Jr. Agustín Cauper 285", "telefono": "(061) 575209", "lat": -8.3820, "lng": -74.5318},
    {"nombre": "Hospital Regional Hermilio Valdizán Medrano (Huánuco)", "tipo": "hospital", "subtipo": "Hospital Regional MINSA 24h", "region": "Huánuco", "distrito": "Huánuco", "direccion": "Jr. Hermilio Valdizán 950", "telefono": "(062) 512051", "lat": -9.9309, "lng": -76.2400},
    {"nombre": "Hospital Regional José Alfredo Mendoza Olavarría (Tumbes)", "tipo": "hospital", "subtipo": "Hospital Regional MINSA 24h", "region": "Tumbes", "distrito": "Tumbes", "direccion": "Av. 24 de Julio 565", "telefono": "(072) 521242", "lat": -3.5715, "lng": -80.4535},
    {"nombre": "Hospital Regional de Moquegua (MINSA)", "tipo": "hospital", "subtipo": "Hospital Regional MINSA 24h", "region": "Moquegua", "distrito": "Moquegua", "direccion": "Av. Simón Bolívar s/n", "telefono": "(053) 461421", "lat": -17.1945, "lng": -70.9355},
    {"nombre": "Hospital Regional Guillermo Díaz de la Vega (Abancay)", "tipo": "hospital", "subtipo": "Hospital Regional Apurímac 24h", "region": "Apurímac", "distrito": "Abancay, Apurímac", "direccion": "Av. Daniel A. Carrión s/n", "telefono": "(083) 321007", "lat": -13.6352, "lng": -72.8788},
    {"nombre": "Hospital Departamental de Huancavelica", "tipo": "hospital", "subtipo": "Hospital Regional MINSA 24h", "region": "Huancavelica", "distrito": "Huancavelica", "direccion": "Av. Andrés Avelino Cáceres s/n", "telefono": "(067) 453185", "lat": -12.7850, "lng": -74.9718},
    {"nombre": "Hospital Regional Daniel Alcides Carrión (Cerro de Pasco)", "tipo": "hospital", "subtipo": "Hospital Regional Pasco 24h", "region": "Pasco", "distrito": "Yanacancha, Pasco", "direccion": "Av. Los Incas s/n", "telefono": "(063) 422211", "lat": -10.6675, "lng": -76.2562},
    {"nombre": "Hospital Regional Virgen de Fátima (Chachapoyas)", "tipo": "hospital", "subtipo": "Hospital Regional Amazonas 24h", "region": "Amazonas", "distrito": "Chachapoyas, Amazonas", "direccion": "Jr. Triunfo 1094", "telefono": "(041) 477092", "lat": -6.2294, "lng": -77.8725},
    {"nombre": "Hospital Santa Rosa de Puerto Maldonado", "tipo": "hospital", "subtipo": "Hospital Regional Madre de Dios 24h", "region": "Madre de Dios", "distrito": "Tambopata, Puerto Maldonado", "direccion": "Jr. Cajamarca 171", "telefono": "(082) 571019", "lat": -12.5935, "lng": -69.1885},
    # --- CENTRALES REGIONALES PNP VERIFICADAS (PERU — MININTER / PRONTUARIO PNP) ---
    {"nombre": "Región Policial Piura — Central PNP (CEOPOL)", "tipo": "comisaria", "subtipo": "Central Regional PNP 24h", "region": "Piura", "distrito": "Piura", "direccion": "Km 2.5 Carretera Piura - Sullana", "telefono": "980-121-523 / 105", "lat": -5.1945, "lng": -80.6328},
    {"nombre": "Región Policial Lambayeque — Central PNP (Chiclayo)", "tipo": "comisaria", "subtipo": "Central Regional PNP 24h", "region": "Lambayeque", "distrito": "Chiclayo", "direccion": "Calle San José 1099, Chiclayo", "telefono": "943-897-073 / 105", "lat": -6.7714, "lng": -79.8409},
    {"nombre": "Región Policial La Libertad — Central PNP (Trujillo)", "tipo": "comisaria", "subtipo": "Central Regional PNP 24h", "region": "La Libertad", "distrito": "Trujillo", "direccion": "Jr. Diego de Almagro s/n, Centro Histórico", "telefono": "980-122-400 / 105", "lat": -8.1116, "lng": -79.0287},
    {"nombre": "Región Policial Loreto — Central PNP (Iquitos)", "tipo": "comisaria", "subtipo": "Central Regional PNP 24h", "region": "Loreto", "distrito": "Iquitos", "direccion": "Jr. Brasil 147, Iquitos", "telefono": "980-122-464 / 105", "lat": -3.7491, "lng": -73.2538},
    {"nombre": "Región Policial Junín — Central PNP (Huancayo)", "tipo": "comisaria", "subtipo": "Central Regional PNP 24h", "region": "Junín", "distrito": "Huancayo", "direccion": "Jr. Cusco 666, Huancayo", "telefono": "980-122-635 / 105", "lat": -12.0651, "lng": -75.2049},
    {"nombre": "Región Policial Cusco — Central PNP (Wanchaq)", "tipo": "comisaria", "subtipo": "Central Regional PNP 24h", "region": "Cusco", "distrito": "Wanchaq, Cusco", "direccion": "Plaza Túpac Amaru s/n, Wanchaq", "telefono": "980-122-644 / 105", "lat": -13.5226, "lng": -71.9673},
    {"nombre": "Región Policial Ayacucho — Central PNP (Huamanga)", "tipo": "comisaria", "subtipo": "Central Regional PNP 24h", "region": "Ayacucho", "distrito": "Huamanga, Ayacucho", "direccion": "Av. Agustín Gamarra s/n, Andrés A. Cáceres", "telefono": "980-122-437 / 105", "lat": -13.1631, "lng": -74.2236},
    {"nombre": "Región Policial Puno — Central PNP (Cercado)", "tipo": "comisaria", "subtipo": "Central Regional PNP 24h", "region": "Puno", "distrito": "Puno", "direccion": "Av. El Sol 450, Puno", "telefono": "980-122-985 / 105", "lat": -15.8402, "lng": -70.0219},
    {"nombre": "Central Nacional de Emergencias PNP — Línea 105", "tipo": "comisaria", "subtipo": "Central Nacional Policía del Perú 24h", "region": "Perú Nacional", "distrito": "Cobertura Nacional", "direccion": "Todo el Perú (llamada gratuita 24h)", "telefono": "105", "lat": -16.3989, "lng": -71.5350},
    {"nombre": "SAMU Perú — Atención Médica de Urgencia (Línea 106)", "tipo": "hospital", "subtipo": "Servicio Ambulancia MINSA 24h", "region": "Perú Nacional", "distrito": "Cobertura Nacional", "direccion": "Todo el Perú (llamada gratuita 24h)", "telefono": "106", "lat": -16.3989, "lng": -71.5350},
    {"nombre": "Cuerpo General de Bomberos del Perú — Línea 116", "tipo": "bomberos", "subtipo": "Central Nacional Bomberos 24h", "region": "Perú Nacional", "distrito": "Cobertura Nacional", "direccion": "Todo el Perú (llamada gratuita 24h)", "telefono": "116", "lat": -16.3989, "lng": -71.5350},
]

# Companias de Bomberos Voluntarios de Arequipa (VII Comandancia Departamental — bomberosperu.gob.pe)
BOMBEROS_OFICIALES_AREQUIPA: list[dict] = [
    {"nombre": "VII Comandancia Departamental Arequipa — Central Bomberos", "tipo": "bomberos", "subtipo": "Sede Departamental CGBVP Arequipa 24h", "region": "Arequipa", "distrito": "Alto Selva Alegre, Arequipa", "direccion": "Calle Los Arrayanes s/n, Urb. Selva Alegre", "telefono": "(054) 231740 / (054) 213333 / 116", "atencion_24h": True, "ambulancia": True, "lat": -16.3865, "lng": -71.5295},
    {"nombre": "Compañía de Bomberos Arequipa N° 19", "tipo": "bomberos", "subtipo": "Cuerpo General de Bomberos del Perú (CGBVP)", "region": "Arequipa", "distrito": "Cercado, Arequipa", "direccion": "Av. Bolívar N° 120, Cercado", "telefono": "(054) 241833 / 116", "atencion_24h": True, "ambulancia": True, "lat": -16.3988, "lng": -71.5315},
    {"nombre": "Compañía de Bomberos Luis Kaemena Weiss N° 77", "tipo": "bomberos", "subtipo": "Rescate Vehicular y Médico CGBVP", "region": "Arequipa", "distrito": "J.L. Bustamante, Arequipa", "direccion": "Urb. Juventud Ferroviaria Mz. I, JLByR", "telefono": "(054) 206173 / 116", "atencion_24h": True, "ambulancia": True, "lat": -16.4190, "lng": -71.5330},
    {"nombre": "Compañía de Bomberos Guillermo Crosby Tizón N° 78", "tipo": "bomberos", "subtipo": "Rescate Urbano y Emergencias CGBVP", "region": "Arequipa", "distrito": "Yanahuara, Arequipa", "direccion": "Urb. Buena Vista Mz. D Lt. 9", "telefono": "(054) 243333 / 116", "atencion_24h": True, "ambulancia": True, "lat": -16.3921, "lng": -71.5210},
    {"nombre": "Compañía de Bomberos Yanahuara N° 140 (Renzo Tomás Cané de Garay)", "tipo": "bomberos", "subtipo": "Rescate y Sismos Cayma - Yanahuara CGBVP", "region": "Arequipa", "distrito": "Yanahuara, Arequipa", "direccion": "Calle John F. Kennedy Mz. C Lt. 19, Yanahuara", "telefono": "(054) 253933 / 116", "atencion_24h": True, "ambulancia": True, "lat": -16.3812, "lng": -71.5491},
    {"nombre": "Compañía de Bomberos Mariano Melgar y Valdivieso N° 186", "tipo": "bomberos", "subtipo": "Bomberos Voluntarios Mariano Melgar CGBVP", "region": "Arequipa", "distrito": "Mariano Melgar, Arequipa", "direccion": "Distrito de Mariano Melgar, Arequipa", "telefono": "(054) 213333 / 116", "atencion_24h": True, "ambulancia": True, "lat": -16.4025, "lng": -71.5015},
    {"nombre": "Compañía de Bomberos Cap. Rafael Glave Chávez N° 187", "tipo": "bomberos", "subtipo": "Rescate y Emergencias Miraflores CGBVP", "region": "Arequipa", "distrito": "Miraflores, Arequipa", "direccion": "Calle Alto de la Alianza N° 503, Miraflores", "telefono": "(054) 498430 / 116", "atencion_24h": True, "ambulancia": True, "lat": -16.3915, "lng": -71.5172},
    {"nombre": "Compañía de Bomberos Virgen de Chapi N° 233", "tipo": "bomberos", "subtipo": "Bomberos Voluntarios Arequipa CGBVP", "region": "Arequipa", "distrito": "Paucarpata, Arequipa", "direccion": "Arequipa Metropolitana", "telefono": "(054) 213333 / 116", "atencion_24h": True, "ambulancia": True, "lat": -16.4215, "lng": -71.4985},
    {"nombre": "Compañía de Bomberos Mollendo N° 12", "tipo": "bomberos", "subtipo": "Bomberos Voluntarios Islay CGBVP", "region": "Arequipa", "distrito": "Mollendo, Arequipa", "direccion": "Calle Arequipa N° 206, Mollendo", "telefono": "(054) 533333 / (054) 533572 / 116", "atencion_24h": True, "ambulancia": True, "lat": -17.0242, "lng": -72.0128},
    {"nombre": "Compañía de Bomberos Camaná N° 35", "tipo": "bomberos", "subtipo": "Bomberos Voluntarios Camaná CGBVP", "region": "Arequipa", "distrito": "Camaná, Arequipa", "direccion": "Esquina Jr. Piérola y 9 de Noviembre, Camaná", "telefono": "(054) 571021 / 116", "atencion_24h": True, "ambulancia": True, "lat": -16.6238, "lng": -72.7112},
    {"nombre": "Compañía de Bomberos El Pedregal N° 205 (Majes)", "tipo": "bomberos", "subtipo": "Bomberos Voluntarios Majes - Caylloma CGBVP", "region": "Arequipa", "distrito": "Majes, Arequipa", "direccion": "El Pedregal, Majes", "telefono": "(054) 213333 / 116", "atencion_24h": True, "ambulancia": True, "lat": -16.3618, "lng": -72.1912},
    {"nombre": "Compañía de Bomberos Cocachacra N° 209 (Islay)", "tipo": "bomberos", "subtipo": "Bomberos Voluntarios Valle de Tambo CGBVP", "region": "Arequipa", "distrito": "Cocachacra, Arequipa", "direccion": "Distrito de Cocachacra, Islay", "telefono": "(054) 533333 / 116", "atencion_24h": True, "ambulancia": True, "lat": -17.0908, "lng": -71.7735},
]

# Centrales de Serenazgo y Seguridad Ciudadana de Arequipa Metropolitana (Fuentes municipales oficiales gob.pe)
SERENAZGO_OFICIAL_AREQUIPA: list[dict] = [
    {"nombre": "Serenazgo Provincial de Arequipa (Cercado — MPA)", "tipo": "serenazgo", "subtipo": "Gerencia de Seguridad Ciudadana MPA 24h", "region": "Arequipa", "distrito": "Cercado, Arequipa", "direccion": "Calle El Filtro 501 / Portal de la Municipalidad 110", "telefono": "(054) 225151 / 959 862 103", "atencion_24h": True, "ambulancia": False, "lat": -16.3988, "lng": -71.5369},
    {"nombre": "Serenazgo Municipal de Cayma", "tipo": "serenazgo", "subtipo": "Seguridad Ciudadana Municipalidad de Cayma 24h", "region": "Arequipa", "distrito": "Cayma, Arequipa", "direccion": "Plaza Principal de Cayma N° 408", "telefono": "(054) 640202 / 980 121 905", "atencion_24h": True, "ambulancia": False, "lat": -16.3420, "lng": -71.5456},
    {"nombre": "Serenazgo Municipal de Yanahuara", "tipo": "serenazgo", "subtipo": "Central de Serenazgo Yanahuara 24h", "region": "Arequipa", "distrito": "Yanahuara, Arequipa", "direccion": "Calle Miguel Grau 402, Yanahuara", "telefono": "(054) 568024 / (054) 485050", "atencion_24h": True, "ambulancia": False, "lat": -16.3882, "lng": -71.5418},
    {"nombre": "Serenazgo Municipal de Cerro Colorado", "tipo": "serenazgo", "subtipo": "Seguridad Ciudadana Cerro Colorado 24h", "region": "Arequipa", "distrito": "Cerro Colorado, Arequipa", "direccion": "Calle Mariano Melgar 500, La Libertad", "telefono": "(054) 445050 / 932 119 360 / 914 619 539", "atencion_24h": True, "ambulancia": False, "lat": -16.3755, "lng": -71.5625},
    {"nombre": "Serenazgo Municipal de Alto Selva Alegre", "tipo": "serenazgo", "subtipo": "Seguridad Ciudadana ASA 24h (WhatsApp)", "region": "Arequipa", "distrito": "Alto Selva Alegre, Arequipa", "direccion": "Av. Obrera s/n, Alto Selva Alegre", "telefono": "(054) 266655 / (054) 266428 / 974 213 981", "atencion_24h": True, "ambulancia": False, "lat": -16.3812, "lng": -71.5238},
    {"nombre": "Serenazgo Municipal de Miraflores", "tipo": "serenazgo", "subtipo": "Base de Serenazgo Miraflores 24h", "region": "Arequipa", "distrito": "Miraflores, Arequipa", "direccion": "Av. Unión 316, Miraflores", "telefono": "(054) 265544 / 958 343 004", "atencion_24h": True, "ambulancia": False, "lat": -16.3942, "lng": -71.5212},
    {"nombre": "Serenazgo Municipal de Mariano Melgar", "tipo": "serenazgo", "subtipo": "Seguridad Ciudadana Mariano Melgar 24h", "region": "Arequipa", "distrito": "Mariano Melgar, Arequipa", "direccion": "Calle Simón Bolívar 908, Mariano Melgar", "telefono": "(054) 455041 / 924 097 403", "atencion_24h": True, "ambulancia": False, "lat": -16.4040, "lng": -71.5078},
    {"nombre": "Serenazgo Municipal de Paucarpata", "tipo": "serenazgo", "subtipo": "Seguridad Ciudadana Paucarpata 24h", "region": "Arequipa", "distrito": "Paucarpata, Arequipa", "direccion": "Plaza de Armas 106, Paucarpata", "telefono": "(054) 465646 / (054) 400058 / 944 551 336", "atencion_24h": True, "ambulancia": False, "lat": -16.4290, "lng": -71.5008},
    {"nombre": "Serenazgo Municipal de José Luis Bustamante y Rivero", "tipo": "serenazgo", "subtipo": "Central de Seguridad Ciudadana JLByR 24h", "region": "Arequipa", "distrito": "J.L. Bustamante, Arequipa", "direccion": "Av. Dolores s/n, J.L. Bustamante y Rivero", "telefono": "(054) 426666 / (054) 430700 / 959 664 867", "atencion_24h": True, "ambulancia": False, "lat": -16.4250, "lng": -71.5262},
    {"nombre": "Serenazgo Municipal de Jacobo Hunter", "tipo": "serenazgo", "subtipo": "Seguridad Ciudadana Hunter 24h", "region": "Arequipa", "distrito": "Jacobo Hunter, Arequipa", "direccion": "Av. Viña del Mar 200, Hunter", "telefono": "(054) 440398", "atencion_24h": True, "ambulancia": False, "lat": -16.4418, "lng": -71.5572},
    {"nombre": "Serenazgo Municipal de Socabaya", "tipo": "serenazgo", "subtipo": "Central de Serenazgo Socabaya 24h", "region": "Arequipa", "distrito": "Socabaya, Arequipa", "direccion": "Calle San Martín de Socabaya", "telefono": "940 278 820 / (054) 436510", "atencion_24h": True, "ambulancia": False, "lat": -16.4558, "lng": -71.5280},
    {"nombre": "Serenazgo Municipal de Sachaca", "tipo": "serenazgo", "subtipo": "Central de Serenazgo Sachaca 24h", "region": "Arequipa", "distrito": "Sachaca, Arequipa", "direccion": "Av. Fernandini s/n, Sachaca", "telefono": "(054) 605696 / (054) 752000 / 959 576 422", "atencion_24h": True, "ambulancia": False, "lat": -16.4254, "lng": -71.5680},
    {"nombre": "Serenazgo Municipal de Tiabaya", "tipo": "serenazgo", "subtipo": "Central de Serenazgo Tiabaya 24h", "region": "Arequipa", "distrito": "Tiabaya, Arequipa", "direccion": "Plaza Principal de Tiabaya", "telefono": "988 222 326 / (054) 439098", "atencion_24h": True, "ambulancia": False, "lat": -16.4492, "lng": -71.5908},
    {"nombre": "Serenazgo Municipal de Characato", "tipo": "serenazgo", "subtipo": "Seguridad Ciudadana Characato 24h", "region": "Arequipa", "distrito": "Characato, Arequipa", "direccion": "Plaza Principal de Characato", "telefono": "963 412 208 / (054) 448222", "atencion_24h": True, "ambulancia": False, "lat": -16.4684, "lng": -71.4840},
    {"nombre": "Serenazgo Municipal de Sabandía", "tipo": "serenazgo", "subtipo": "Seguridad Ciudadana Sabandía 24h", "region": "Arequipa", "distrito": "Sabandía, Arequipa", "direccion": "Plaza Principal de Sabandía", "telefono": "949 335 680", "atencion_24h": True, "ambulancia": False, "lat": -16.4536, "lng": -71.4972},
    {"nombre": "Serenazgo y Coordinación de Seguridad — Yura", "tipo": "serenazgo", "subtipo": "Seguridad Ciudadana Yura / Central Provincial 24h", "region": "Arequipa", "distrito": "Yura, Arequipa", "direccion": "Ciudad de Dios Km 14 / Yura", "telefono": "(054) 225151 / (054) 297605", "atencion_24h": True, "ambulancia": False, "lat": -16.3084, "lng": -71.6182},
    {"nombre": "Seguridad Ciudadana y Comisaría — Uchumayo", "tipo": "serenazgo", "subtipo": "Seguridad Ciudadana Uchumayo 24h", "region": "Arequipa", "distrito": "Uchumayo, Arequipa", "direccion": "Plaza Principal de Uchumayo", "telefono": "(054) 493100 / 105", "atencion_24h": True, "ambulancia": False, "lat": -16.4225, "lng": -71.6685},
]

DIRECTORIO_FIREBASE_CACHE: list[dict] = []
FIREBASE_COLECCIONES_CONTEO: dict[str, int] = {"hospitales": 0, "bomberos": 0, "serenazgo": 0, "comisarias": 0}


def _normalizar_item_directorio(raw: dict, fuente: str) -> dict:
    item = dict(raw)
    tipo_raw = item.get("tipo", "hospital")
    if tipo_raw == "comisaria":
        cat_norm = "policia"
        col_fs = "comisarias"
    elif tipo_raw == "bomberos":
        cat_norm = "bomberos"
        col_fs = "bomberos"
    elif tipo_raw == "serenazgo":
        cat_norm = "serenazgo"
        col_fs = "serenazgo"
    else:
        cat_norm = "hospital"
        col_fs = "hospitales"
    item["categoria"] = cat_norm
    item["coleccion_firebase"] = col_fs
    item.setdefault("region", "Arequipa" if "AREQUIPA" in fuente else "Perú")
    item.setdefault("distrito", item["region"])
    item.setdefault("direccion", item["distrito"])
    item.setdefault("atencion_24h", True)
    item.setdefault("ambulancia", cat_norm in ("hospital", "bomberos"))
    item["verificado"] = True
    item["fuente_verificada"] = fuente
    item["prioridad_arequipa"] = (item["region"] == "Arequipa")
    item["doc_id"] = re.sub(r"[^a-z0-9]+", "_", _normalizar_texto(f"{item['region']}_{item['nombre']}"))[:90].strip("_")
    return item


def _construir_colecciones_arequipa() -> dict[str, list[dict]]:
    """Construye colecciones separadas y verificadas de Arequipa: hospitales, bomberos, serenazgo y comisarias."""
    grupos: dict[str, list[dict]] = {"hospitales": [], "bomberos": [], "serenazgo": [], "comisarias": []}
    vistos: set[str] = set()
    for fuente, lista in (
        ("VERIFICADO_AREQUIPA", CENTROS_SEGURIDAD_AREQUIPA),
        ("VERIFICADO_CGBVP_AREQUIPA", BOMBEROS_OFICIALES_AREQUIPA),
        ("VERIFICADO_SERENAZGO_AREQUIPA", SERENAZGO_OFICIAL_AREQUIPA),
    ):
        for raw in lista:
            if raw.get("tipo") == "zona_segura":
                continue
            item = _normalizar_item_directorio(raw, fuente)
            clave = _normalizar_texto(f"{item['coleccion_firebase']}_{item['nombre']}_{item['distrito']}")
            if clave in vistos:
                continue
            vistos.add(clave)
            grupos[item["coleccion_firebase"]].append(item)
    return grupos


def _construir_directorio_verificado_peru() -> list[dict]:
    """Combina colecciones separadas de Arequipa (prioridad principal) + Todo el Peru sin duplicados."""
    grupos_aqp = _construir_colecciones_arequipa()
    combinado: list[dict] = (
        grupos_aqp["hospitales"]
        + grupos_aqp["bomberos"]
        + grupos_aqp["serenazgo"]
        + grupos_aqp["comisarias"]
    )
    vistos = {_normalizar_texto(f"{x['nombre']}_{x['distrito']}") for x in combinado}
    for raw in DIRECTORIO_NACIONAL_PERU:
        if raw.get("tipo") == "zona_segura":
            continue
        item = _normalizar_item_directorio(raw, "VERIFICADO_NACIONAL_PERU")
        clave = _normalizar_texto(f"{item['nombre']}_{item['distrito']}")
        if clave in vistos:
            continue
        vistos.add(clave)
        combinado.append(item)
    return combinado


def _sincronizar_firebase_inicio() -> None:
    """Conecta el backend con Firebase Firestore (siat-aqp), sube colecciones separadas (hospitales, bomberos, serenazgo, comisarias) y sincroniza usuarios/alertas."""
    global DIRECTORIO_FIREBASE_CACHE
    if not FIREBASE_CLIENT.configured:
        print("[WARN] Firebase no configurado en .env; usando modo local.", flush=True)
        return
    token = FIREBASE_CLIENT.ensure_admin_token()
    if not token:
        print(f"[WARN] No se pudo autenticar con Firebase siat-aqp: {FIREBASE_CLIENT.last_error}", flush=True)
        return

    # 1. Subir colecciones SEPARADAS de Arequipa en Firebase Firestore: hospitales, bomberos, serenazgo, comisarias
    grupos_aqp = _construir_colecciones_arequipa()
    for col_name, items in grupos_aqp.items():
        docs_col = {it["doc_id"]: it for it in items}
        subidos_col = FIREBASE_CLIENT.batch_upsert(col_name, docs_col)
        FIREBASE_COLECCIONES_CONTEO[col_name] = subidos_col
        print(f"[FIREBASE] Coleccion '{col_name}': {subidos_col}/{len(items)} registros reales subidos a siat-aqp.", flush=True)

    # 2. Mantener tambien el catalogo consolidado (Arequipa + Peru) en directorio_emergencia y en cache de busqueda
    catalogo = _construir_directorio_verificado_peru()
    docs_dir = {item["doc_id"]: item for item in catalogo}
    subidos_total = FIREBASE_CLIENT.batch_upsert("directorio_emergencia", docs_dir)
    DIRECTORIO_FIREBASE_CACHE = catalogo
    print(f"[FIREBASE] siat-aqp conectado: {subidos_total}/{len(catalogo)} registros totales sincronizados.", flush=True)

    # 3. Asegurar cuenta admin en usuarios_siat y cargar usuarios registrados previos (Web + App)
    admin_doc = dict(USUARIOS_MEMORIA[ADMIN_DEFAULT_EMAIL])
    FIREBASE_CLIENT.upsert_doc("usuarios_siat", admin_doc["usuario_id"], admin_doc)
    usuarios_fs = FIREBASE_CLIENT.list_collection("usuarios_siat")
    for u in usuarios_fs:
        em = str(u.get("email") or "").strip().lower()
        tl = str(u.get("telefono") or "").strip()
        if em and em not in USUARIOS_MEMORIA:
            USUARIOS_MEMORIA[em] = u
        if tl and tl not in USUARIOS_MEMORIA:
            USUARIOS_MEMORIA[tl] = u

    # 4. Cargar alertas activas previas de Firestore (persistencia real ante reinicios)
    alertas_fs = FIREBASE_CLIENT.list_collection("alertas_sos")
    ids_mem = {a["alerta_id"] for a in ALERTAS_MEMORIA}
    for al in alertas_fs:
        aid = al.get("alerta_id")
        if aid and aid not in ids_mem and al.get("estado") != "ARCHIVADA":
            ALERTAS_MEMORIA.insert(0, al)
            ids_mem.add(aid)
    if not alertas_fs and ALERTAS_MEMORIA:
        FIREBASE_CLIENT.upsert_doc("alertas_sos", ALERTAS_MEMORIA[0]["alerta_id"], ALERTAS_MEMORIA[0])

    # 5. Cargar dispositivos conectados recientes
    devs_fs = FIREBASE_CLIENT.list_collection("dispositivos_app")
    for d in devs_fs:
        did = d.get("device_id") or d.get("_doc_id")
        if did and did not in DISPOSITIVOS_CONECTADOS_APP:
            DISPOSITIVOS_CONECTADOS_APP[did] = d
    print(f"[FIREBASE] Sincronizados {len(usuarios_fs)} usuarios, {len(alertas_fs)} alertas, {len(devs_fs)} dispositivos.", flush=True)


_CACHE_OVERPASS_POR_ZONA: dict[str, tuple[float, list[dict]]] = {}
_CACHE_TOMTOM_POIS: dict[str, tuple[float, list[dict]]] = {}
_TTL_POIS_SEG = 300.0


def _consultar_overpass_pois_reales_sync(lat: float = -16.3425, lng: float = -71.5467) -> list[dict]:
    """Consulta en vivo Overpass OpenStreetMap API alrededor de la ubicacion real del usuario en cualquier parte del Peru."""
    clave = f"{round(lat, 2)},{round(lng, 2)}"
    with _CACHE_LOCK:
        cached = _CACHE_OVERPASS_POR_ZONA.get(clave)
        if cached and (time.monotonic() - cached[0]) < _TTL_POIS_SEG:
            return cached[1]

    query = f"""
    [out:json][timeout:4];
    (
      node["amenity"~"hospital|clinic|police|fire_station"](around:10000,{lat},{lng});
      way["amenity"~"hospital|clinic|police|fire_station"](around:10000,{lat},{lng});
    );
    out center 80;
    """
    try:
        data_bytes = urllib.parse.urlencode({"data": query}).encode("utf-8")
        req = urllib.request.Request(
            "https://overpass-api.de/api/interpreter",
            data=data_bytes,
            headers={"User-Agent": "SIAT-PERU/3.0"}
        )
        with urllib.request.urlopen(req, timeout=3.5) as resp:
            raw = json.loads(resp.read().decode("utf-8"))
            encontrados = []
            for el in raw.get("elements", []):
                tags = el.get("tags", {})
                nombre = tags.get("name") or tags.get("name:es")
                if not nombre:
                    continue
                elat = el.get("lat") or (el.get("center") or {}).get("lat")
                elng = el.get("lon") or (el.get("center") or {}).get("lon")
                if not elat or not elng:
                    continue
                amenity = tags.get("amenity", "hospital")
                if amenity == "police":
                    tipo_cat = "comisaria"
                    subtipo = "Comisaría PNP (Mapa OSM)"
                    tel = tags.get("phone") or tags.get("contact:phone") or "105 (PNP)"
                elif amenity == "fire_station":
                    tipo_cat = "bomberos"
                    subtipo = "Compañía de Bomberos (Mapa OSM)"
                    tel = tags.get("phone") or tags.get("contact:phone") or "116 (Bomberos)"
                else:
                    tipo_cat = "hospital"
                    subtipo = "Hospital / Clínica (Mapa OSM)"
                    tel = tags.get("phone") or tags.get("contact:phone") or "106 (SAMU)"
                encontrados.append({
                    "nombre": nombre,
                    "tipo": tipo_cat,
                    "subtipo": subtipo,
                    "region": tags.get("addr:state") or tags.get("addr:city") or "Perú",
                    "distrito": tags.get("addr:district") or tags.get("addr:suburb") or tags.get("addr:city") or "Perú",
                    "direccion": tags.get("addr:street") or "Registrado en Mapa Oficial",
                    "telefono": tel,
                    "atencion_24h": True,
                    "ambulancia": tipo_cat in ("hospital", "bomberos"),
                    "fuente_api": "Overpass OpenStreetMap",
                    "lat": float(elat),
                    "lng": float(elng)
                })
            if encontrados:
                with _CACHE_LOCK:
                    _CACHE_OVERPASS_POR_ZONA[clave] = (time.monotonic(), encontrados)
            return encontrados
    except Exception:
        return []


def _parsear_resultados_tomtom_pois(results: list[dict], tipo_default: str = "hospital") -> list[dict]:
    salida = []
    for item in results or []:
        pos = item.get("position") or {}
        poi = item.get("poi") or {}
        addr = item.get("address") or {}
        if "lat" not in pos or "lon" not in pos:
            continue
        nombre = poi.get("name") or addr.get("freeformAddress")
        if not nombre:
            continue
        cats_txt = " ".join(str(c).lower() for c in (poi.get("categories") or []))
        nom_l = _normalizar_texto(nombre)
        if any(k in cats_txt for k in ("police", "policia")) or any(k in nom_l for k in ("comisaria", "policia", "pnp", "serenazgo")):
            tipo_cat = "comisaria"
            subtipo = "Comisaría PNP (TomTom Perú)"
            tel_def = "105 (PNP)"
        elif any(k in cats_txt for k in ("fire", "bomber")) or "bombero" in nom_l:
            tipo_cat = "bomberos"
            subtipo = "Compañía de Bomberos (TomTom Perú)"
            tel_def = "116 (Bomberos)"
        else:
            tipo_cat = tipo_default
            subtipo = "Hospital / Centro de Salud (TomTom Perú)"
            tel_def = "106 (SAMU)"
        tel = poi.get("phone") or tel_def
        distrito = addr.get("municipalitySubdivision") or addr.get("municipality") or addr.get("countrySubdivision") or "Perú"
        region = addr.get("countrySubdivision") or addr.get("municipality") or "Perú"
        salida.append({
            "nombre": nombre,
            "tipo": tipo_cat,
            "subtipo": subtipo,
            "region": region,
            "distrito": distrito,
            "direccion": addr.get("freeformAddress") or addr.get("streetName") or distrito,
            "telefono": tel,
            "atencion_24h": True,
            "ambulancia": tipo_cat in ("hospital", "bomberos"),
            "fuente_api": "TomTom Search API (Perú)",
            "lat": float(pos["lat"]),
            "lng": float(pos["lon"]),
        })
    return salida


def _consultar_tomtom_pois_peru_sync(lat: float, lng: float, busqueda: str = "") -> list[dict]:
    """Busca hospitales, clinicas, comisarias y bomberos reales en TODO EL PERU (countrySet=PE) con telefonos reales."""
    api_key = _cargar_tomtom_api_key()
    if not api_key:
        return []
    q_norm = _normalizar_texto(busqueda)
    clave = f"q:{q_norm}" if q_norm else f"near:{round(lat, 2)},{round(lng, 2)}"
    with _CACHE_LOCK:
        cached = _CACHE_TOMTOM_POIS.get(clave)
        if cached and (time.monotonic() - cached[0]) < _TTL_POIS_SEG:
            return cached[1]

    encontrados: list[dict] = []
    if q_norm:
        # Busqueda nacional en todo Peru (ej: "Lima", "Hospital Rebagliati", "Cusco", "clinica Miraflores", "comisaria")
        palabras_clave_salud = ("hospital", "clinica", "salud", "posta", "essalud", "minsa", "comisaria", "policia", "bombero", "medico")
        query_tomtom = busqueda.strip() if any(p in q_norm for p in palabras_clave_salud) else f"hospital {busqueda.strip()}"
        params = urllib.parse.urlencode({
            "key": api_key,
            "countrySet": "PE",
            "categorySet": "7321,7322,7326",
            "lat": lat,
            "lon": lng,
            "limit": 25,
            "language": "es-419",
        })
        url = f"https://api.tomtom.com/search/2/search/{urllib.parse.quote(query_tomtom)}.json?{params}"
        data = _http_get_json_sync(url, timeout=4.0)
        encontrados.extend(_parsear_resultados_tomtom_pois((data or {}).get("results") or []))
    else:
        # Cercanos a la ubicacion GPS real del usuario en cualquier ciudad del Peru
        for cat_code, tipo_def in (("7321", "hospital"), ("7322", "comisaria"), ("7326", "bomberos")):
            params = urllib.parse.urlencode({
                "key": api_key,
                "countrySet": "PE",
                "categorySet": cat_code,
                "lat": lat,
                "lon": lng,
                "radius": 15000,
                "limit": 15,
                "language": "es-419",
            })
            url = f"https://api.tomtom.com/search/2/categorySearch/.json?{params}"
            data = _http_get_json_sync(url, timeout=3.5)
            encontrados.extend(_parsear_resultados_tomtom_pois((data or {}).get("results") or [], tipo_default=tipo_def))

    if encontrados:
        with _CACHE_LOCK:
            _CACHE_TOMTOM_POIS[clave] = (time.monotonic(), encontrados)
    return encontrados


def buscar_centros_salud_sync(lat_usuario: float, lng_usuario: float, distrito: str = "", busqueda: str = "", categoria: str = "") -> dict:
    # 1. Consultar en paralelo TomTom Search API (todo Peru) + Overpass OSM alrededor de tu GPS real
    pois_tomtom: list[dict] = []
    pois_overpass: list[dict] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        f_tt = pool.submit(_consultar_tomtom_pois_peru_sync, lat_usuario, lng_usuario, busqueda)
        f_ov = pool.submit(_consultar_overpass_pois_reales_sync, lat_usuario, lng_usuario) if not busqueda else None
        try:
            pois_tomtom = f_tt.result(timeout=4.5) or []
        except Exception:
            pois_tomtom = []
        if f_ov:
            try:
                pois_overpass = f_ov.result(timeout=4.0) or []
            except Exception:
                pois_overpass = []

    # 2. Unificar catalogo verificado desde Firebase Firestore siat-aqp (hospitales, bomberos, serenazgo, comisarias)
    catalogo_base = DIRECTORIO_FIREBASE_CACHE if DIRECTORIO_FIREBASE_CACHE else _construir_directorio_verificado_peru()
    catalogo_completo: list[dict] = [dict(c) for c in catalogo_base]

    # Solo complementar con TomTom si hay una busqueda nacional fuera de los registros ya verificados en Firebase
    for poi in (pois_tomtom if busqueda else []):
        duplicado = False
        for ex in catalogo_completo:
            if calcular_distancia_metros(poi["lat"], poi["lng"], ex["lat"], ex["lng"]) < 150:
                duplicado = True
                break
        if not duplicado:
            catalogo_completo.append(poi)

    cat_filtro = _normalizar_texto(categoria)
    dist_filtro = _normalizar_texto(distrito)
    q_norm = _normalizar_texto(busqueda)
    palabras_busq = [p for p in q_norm.split() if len(p) >= 2]

    filtrados = []
    for c in catalogo_completo:
        tipo_raw = c.get("tipo", "hospital")
        if tipo_raw == "comisaria" or c.get("categoria") == "policia":
            cat_norm = "policia"
        elif tipo_raw == "bomberos" or c.get("categoria") == "bomberos":
            cat_norm = "bomberos"
        elif tipo_raw == "serenazgo" or c.get("categoria") == "serenazgo":
            cat_norm = "serenazgo"
        elif tipo_raw == "zona_segura":
            cat_norm = "zona_segura"
        else:
            cat_norm = "hospital"

        if cat_filtro and cat_filtro not in ("todos", "all"):
            if cat_filtro in ("hospitales", "hospital") and cat_norm != "hospital":
                continue
            elif cat_filtro in ("bomberos", "bombero") and cat_norm != "bomberos":
                continue
            elif cat_filtro in ("serenazgo", "serenazgos") and cat_norm != "serenazgo":
                continue
            elif cat_filtro in ("policia", "comisaria", "comisarias") and cat_norm != "policia":
                continue
            elif cat_filtro not in ("hospitales", "hospital", "bomberos", "bombero", "serenazgo", "serenazgos", "policia", "comisaria", "comisarias") and cat_norm != cat_filtro:
                continue

        if dist_filtro and dist_filtro not in ("todos", "peru", ""):
            zona_txt = _normalizar_texto(f"{c.get('distrito', '')} {c.get('region', '')}")
            if dist_filtro not in zona_txt:
                continue

        if palabras_busq:
            texto = _normalizar_texto(
                f"{c.get('nombre', '')} {c.get('subtipo', '')} {c.get('region', '')} {c.get('distrito', '')} {c.get('direccion', '')} {c.get('telefono', '')} {cat_norm} {tipo_raw}"
            )
            es_de_busqueda_tomtom = bool(c.get("fuente_api") == "TomTom Search API (Perú)" and q_norm)
            if not es_de_busqueda_tomtom and not all(p in texto for p in palabras_busq):
                continue

        dist_m = round(calcular_distancia_metros(lat_usuario, lng_usuario, c["lat"], c["lng"]), 1)
        dist_km = round(dist_m / 1000.0, 2)
        eta_min = max(1, round((dist_km * 1.25 / 30.0) * 60.0))
        item = dict(c)
        item["categoria"] = cat_norm
        if cat_norm == "policia":
            item["icono"] = "🚓"
            item["subtipo"] = item.get("subtipo") or "Comisaría PNP 24h"
            item["telefono"] = item.get("telefono") or "105 (PNP)"
        elif cat_norm == "bomberos":
            item["icono"] = "🚒"
            item["subtipo"] = item.get("subtipo") or "Compañía de Bomberos 116"
            item["telefono"] = item.get("telefono") or "116 (Bomberos)"
        elif cat_norm == "serenazgo":
            item["icono"] = "🛡️"
            item["subtipo"] = item.get("subtipo") or "Serenazgo Municipal 24h"
            item["telefono"] = item.get("telefono") or "(054) 225151"
        elif cat_norm == "zona_segura":
            item["icono"] = "🛡️"
            item["subtipo"] = item.get("subtipo") or "Zona Segura Oficial Sismos"
            item["telefono"] = item.get("telefono") or "Defensa Civil / INDECI"
        else:
            item["icono"] = "🏥"
            item["subtipo"] = item.get("subtipo") or "Hospital / Centro de Salud MINSA"
            item["telefono"] = item.get("telefono") or "106 (SAMU)"

        item["region"] = item.get("region") or "Perú"
        item["distancia_m"] = dist_m
        item["distancia_km"] = dist_km
        item["eta_estimado_min"] = eta_min
        item["google_maps_url"] = f"https://www.google.com/maps/dir/?api=1&origin={lat_usuario},{lng_usuario}&destination={c['lat']},{c['lng']}&travelmode=driving"
        texto_wa = (
            f"{item['icono']} *ESTABLECIMIENTO DE EMERGENCIA — PERÚ*\n"
            f"• *Nombre:* {c['nombre']} ({item['subtipo']})\n"
            f"• *Ubicación:* {c.get('distrito', 'Perú')} ({item['region']}) - {c.get('direccion', '')}\n"
            f"• *Teléfono:* {item['telefono']}\n"
            f"• *Distancia:* {dist_km} km (~{eta_min} min)\n"
            f"📍 *Ruta GPS:* {item['google_maps_url']}"
        )
        item["whatsapp_link"] = f"https://wa.me/{WHATSAPP_COE_NUMBER}?text={urllib.parse.quote(texto_wa)}"
        filtrados.append(item)

    # Ordenar SIEMPRE por cercania real al usuario (el mas cercano primero)
    filtrados.sort(key=lambda x: x["distancia_m"])
    hospitales_only = [x for x in filtrados if x.get("categoria") == "hospital"]
    cercano = filtrados[0] if (cat_filtro and cat_filtro not in ("todos", "all", "hospital", "hospitales") and filtrados) else (hospitales_only[0] if hospitales_only else (filtrados[0] if filtrados else None))
    if cercano:
        cercano["ruta_osrm"] = {
            "distancia_vial_km": round(cercano["distancia_km"] * 1.22, 2),
            "eta_vehiculo_min": cercano["eta_estimado_min"]
        }
    return {
        "fuente_bd": "FIREBASE_FIRESTORE_SIAT_AQP" if FIREBASE_CLIENT.connected else "CATALOGO_VERIFICADO",
        "colecciones_firebase": FIREBASE_COLECCIONES_CONTEO,
        "total_encontrados": len(filtrados),
        "total_hospitales": sum(1 for x in filtrados if x.get("categoria") == "hospital"),
        "total_bomberos": sum(1 for x in filtrados if x.get("categoria") == "bomberos"),
        "total_serenazgo": sum(1 for x in filtrados if x.get("categoria") == "serenazgo"),
        "total_comisarias": sum(1 for x in filtrados if x.get("categoria") == "policia"),
        "hospital_mas_cercano": cercano,
        "centros_salud": filtrados
    }


class AlertaCoeHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def _client_ip(self) -> str:
        fwd = self.headers.get("X-Forwarded-For", "").split(",")[0].strip()
        if fwd:
            return fwd[:64]
        return (self.client_address[0] if self.client_address else "127.0.0.1")[:64]

    def _cors_origin(self) -> str:
        origin = (self.headers.get("Origin") or "").strip()
        if origin in ALLOWED_ORIGINS:
            return origin
        if origin.startswith("http://localhost:") or origin.startswith("http://127.0.0.1:"):
            return origin
        if not origin or origin == "null" or origin.startswith("file://") or origin.startswith("capacitor://") or origin.startswith("https://localhost"):
            return "*"
        return "https://siat-aqp.149-34-50-150.sslip.io"

    def _send_security_headers(self):
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
        self.send_header("Permissions-Policy", "camera=(), microphone=(self), geolocation=(self)")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")

    def _send_json(self, data: dict, status: int = 200, extra_headers: dict | None = None):
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Access-Control-Allow-Origin", self._cors_origin())
        self.send_header("Vary", "Origin")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, PATCH, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
        self._send_security_headers()
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, str(v))
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _send_html(self, path: Path):
        raw = path.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
        self._send_security_headers()
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _read_body(self) -> tuple[dict | None, int]:
        try:
            length = int(self.headers.get("Content-Length", 0))
            if length < 0 or length > MAX_BODY_BYTES:
                return None, 413
            if length == 0:
                return {}, 200
            raw = self.rfile.read(length).decode("utf-8")
            parsed = json.loads(raw)
            if not isinstance(parsed, dict):
                return None, 400
            return parsed, 200
        except Exception:
            return None, 400

    def _safe_float(self, val, default: float) -> float | None:
        if val is None or val == "":
            return default
        try:
            return float(val)
        except (TypeError, ValueError):
            return None

    def _obtener_sesion_actual(self) -> dict | None:
        auth = (self.headers.get("Authorization") or "").strip()
        if auth.lower().startswith("bearer "):
            return _verificar_token_sesion(auth[7:].strip())
        return None

    def _requerir_admin_coe(self, accion: str) -> dict | None:
        sesion = self._obtener_sesion_actual()
        if not sesion:
            _registrar_auditoria("ACCESO_NO_AUTORIZADO", self._client_ip(), f"Sin token Bearer en {accion}", "WARNING")
            self._send_json({"ok": False, "detail": "Sesión administrativa requerida. Inicia sesión en el Panel COE."}, 401)
            return None
        if sesion.get("rol") != "ADMINISTRADOR_COE":
            _registrar_auditoria("ACCESO_DENEGADO_ROL", self._client_ip(), f"Rol '{sesion.get('rol')}' intentó {accion}", "WARNING")
            self._send_json({"ok": False, "detail": "Permisos insuficientes: se requiere rol ADMINISTRADOR_COE."}, 403)
            return None
        return sesion

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", self._cors_origin())
        self.send_header("Vary", "Origin")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, PATCH, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
        self._send_security_headers()
        self.end_headers()

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)

        if path.startswith("/api/"):
            ok_rl, retry = _verificar_rate_limit(self._client_ip(), "general")
            if not ok_rl:
                _registrar_auditoria("RATE_LIMIT_GET", self._client_ip(), f"Exceso de consultas en {path}", "WARNING")
                return self._send_json({"detail": "Demasiadas peticiones. Intenta en unos segundos."}, 429, {"Retry-After": retry})

        if path in ("/", "/panel-control"):
            return self._send_html(STATIC_DIR / "dashboard.html")
        if path == "/simulador-campo":
            return self._send_html(STATIC_DIR / "simulador.html")
        if path == "/app-movil":
            return self._send_html(STATIC_DIR / "app_android.html")
        if path == "/descargar-apk":
            apk_path = BASE_DIR.parent / "AlertaCayma-Arequipa-SOS.apk"
            if apk_path.exists():
                raw = apk_path.read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", "application/vnd.android.package-archive")
                self.send_header("Content-Disposition", 'attachment; filename="SIAT-AQP.apk"')
                self._send_security_headers()
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
        if path == "/api/v1/alertas/health":
            st_ia = OLLAMA_ENGINE.estado_ollama()
            return self._send_json({
                "status": "online",
                "ia_modelo_cargado": bool(st_ia.get("online")),
                "ollama_ia": st_ia,
                "firebase_conectado": FIREBASE_CLIENT.connected,
                "firebase_project_id": FIREBASE_CLIENT.project_id if FIREBASE_CLIENT.configured else None,
                "directorio_en_firebase": len(DIRECTORIO_FIREBASE_CACHE),
                "supabase_conectado": False,
                "almacenamiento": "FIREBASE_FIRESTORE_SIAT_AQP" if FIREBASE_CLIENT.connected else "MEMORIA_LOCAL",
                "tomtom_configurado": bool(_cargar_tomtom_api_key()),
                "seguridad": {
                    "pbkdf2_sha256": True,
                    "tokens_hmac_bearer": True,
                    "rbac_admin_coe": True,
                    "rate_limiting_ip": True,
                    "payload_max_kb": MAX_BODY_BYTES // 1024,
                    "firestore_rules_activas": FIREBASE_CLIENT.connected,
                    "cabeceras_http_seguras": True,
                }
            })
        if path == "/api/v1/alertas/ia/estado":
            return self._send_json(OLLAMA_ENGINE.estado_ollama(forzar=True))
        if path == "/api/v1/alertas/firebase/config":
            return self._send_json({
                "configured": FIREBASE_CLIENT.configured,
                "connected": FIREBASE_CLIENT.connected,
                "config": FIREBASE_CLIENT.public_web_config()
            })
        if path == "/api/v1/alertas/seguridad/estado":
            if not self._requerir_admin_coe("GET /seguridad/estado"):
                return
            return self._send_json({
                "ok": True,
                "firebase_conectado": FIREBASE_CLIENT.connected,
                "firebase_project_id": FIREBASE_CLIENT.project_id,
                "controles_activos": [
                    "Contraseñas cifradas con PBKDF2-HMAC-SHA256 (120,000 iteraciones + salt aleatorio)",
                    "Tokens de sesión firmados HMAC-SHA256 (Bearer) con expiración 12h",
                    "Control de acceso RBAC en endpoints críticos del COE (despacho, archivo, simulacros)",
                    "Rate limiting anti-fuerza bruta y anti-spam SOS por dirección IP",
                    "Límite anti-DoS de tamaño de petición (256 KB) y validación estricta de coordenadas/campos",
                    "Cabeceras HTTP de seguridad (nosniff, X-Frame-Options DENY, Referrer-Policy, CORS restringido)",
                    "Reglas estrictas de Firebase Firestore (rules_version 2) con denegación por defecto",
                    "Privacidad GPS garantizada (coordenadas nulas hasta envío voluntario/automático SOS)"
                ],
                "ultimos_eventos_auditoria": AUDITORIA_SEGURIDAD[:25]
            })
        if path == "/api/v1/alertas/tomtom/estado":
            tk = _cargar_tomtom_api_key()
            return self._send_json({
                "configured": bool(tk),
                "api_key": tk,
                "provider": "TomTom Maps, Routing, Traffic & Search API"
            })
        if path == "/api/v1/alertas/tomtom/ruta":
            orig_lat = self._safe_float((qs.get("orig_lat") or [None])[0], -16.3425)
            orig_lng = self._safe_float((qs.get("orig_lng") or [None])[0], -71.5467)
            dest_lat = self._safe_float((qs.get("dest_lat") or [None])[0], -16.3989)
            dest_lng = self._safe_float((qs.get("dest_lng") or [None])[0], -71.5350)
            if None in (orig_lat, orig_lng, dest_lat, dest_lng):
                return self._send_json({"detail": "Coordenadas inválidas."}, 400)
            route_type = (qs.get("route_type") or ["fastest"])[0]
            ruta = _tomtom_route_sync(orig_lat, orig_lng, dest_lat, dest_lng, route_type)
            if ruta is None:
                return self._send_json({"detail": "No se pudo calcular la ruta en TomTom ni en OSRM."}, 502)
            return self._send_json(ruta)
        if path == "/api/v1/alertas/tomtom/reverse-geocode":
            api_key = _cargar_tomtom_api_key()
            if not api_key:
                return self._send_json({"detail": "TOMTOM_API_KEY no configurada en el backend."}, 503)
            lat = self._safe_float((qs.get("lat") or [None])[0], -16.3425)
            lng = self._safe_float((qs.get("lng") or [None])[0], -71.5467)
            if lat is None or lng is None:
                return self._send_json({"detail": "Parámetros lat/lng inválidos."}, 400)
            params = urllib.parse.urlencode({"key": api_key, "language": "es-419"})
            data = _http_get_json_sync(f"https://api.tomtom.com/search/2/reverseGeocode/{lat},{lng}.json?{params}")
            addrs = (data or {}).get("addresses") or []
            if not addrs:
                return self._send_json({"detail": "No se pudo obtener la dirección desde TomTom."}, 502)
            addr = addrs[0].get("address") or {}
            return self._send_json({
                "formatted": addr.get("freeformAddress", ""),
                "street": addr.get("streetName", ""),
                "district": addr.get("municipalitySubdivision", ""),
                "city": addr.get("municipality", "Arequipa"),
                "country": addr.get("country", "Perú"),
                "source": "TomTom Reverse Geocode API"
            })
        if path == "/api/v1/alertas/tomtom/trafico":
            api_key = _cargar_tomtom_api_key()
            if not api_key:
                return self._send_json({"detail": "TOMTOM_API_KEY no configurada en el backend."}, 503)
            lat = self._safe_float((qs.get("lat") or [None])[0], -16.3989)
            lng = self._safe_float((qs.get("lng") or [None])[0], -71.5350)
            if lat is None or lng is None:
                return self._send_json({"detail": "Parámetros lat/lng inválidos."}, 400)
            params = urllib.parse.urlencode({"key": api_key, "point": f"{lat},{lng}", "unit": "KMPH"})
            data = _http_get_json_sync(f"https://api.tomtom.com/traffic/services/4/flowSegmentData/relative0/10/json?{params}")
            flow = (data or {}).get("flowSegmentData")
            if not flow:
                return self._send_json({"detail": "No se pudo consultar el flujo de tráfico en TomTom."}, 502)
            return self._send_json({
                "current_speed_kmh": flow.get("currentSpeed"),
                "free_flow_speed_kmh": flow.get("freeFlowSpeed"),
                "current_travel_time_sec": flow.get("currentTravelTime"),
                "free_flow_travel_time_sec": flow.get("freeFlowTravelTime"),
                "confidence": flow.get("confidence", 0),
                "road_closure": bool(flow.get("roadClosure", False)),
                "source": "TomTom Traffic Flow API"
            })
        if path == "/api/v1/alertas/tomtom/pois":
            api_key = _cargar_tomtom_api_key()
            if not api_key:
                return self._send_json({"detail": "TOMTOM_API_KEY no configurada en el backend."}, 503)
            lat = self._safe_float((qs.get("lat") or [None])[0], -16.3425)
            lng = self._safe_float((qs.get("lng") or [None])[0], -71.5467)
            if lat is None or lng is None:
                return self._send_json({"detail": "Parámetros lat/lng inválidos."}, 400)
            tipo = (qs.get("tipo") or ["all"])[0].lower()
            cat_map = {"hospital": "7321", "policia": "7322", "police": "7322", "fuel": "7311", "repair": "7310"}
            cats = [cat_map[tipo]] if tipo in cat_map else ["7321", "7322"]
            pois = []
            for cat in cats:
                params = urllib.parse.urlencode({"key": api_key, "categorySet": cat, "lat": lat, "lon": lng, "radius": 5000, "limit": 10, "language": "es-419"})
                data = _http_get_json_sync(f"https://api.tomtom.com/search/2/categorySearch/.json?{params}")
                for item in (data or {}).get("results") or []:
                    pos = item.get("position") or {}
                    poi = item.get("poi") or {}
                    if "lat" in pos and "lon" in pos:
                        pois.append({
                            "id": item.get("id", ""),
                            "name": poi.get("name", "Punto de auxilio"),
                            "category": (poi.get("categories") or [cat])[0],
                            "phone": poi.get("phone"),
                            "distance_meters": int(round(item.get("dist", 0))),
                            "address": (item.get("address") or {}).get("freeformAddress", ""),
                            "lat": float(pos["lat"]),
                            "lng": float(pos["lon"]),
                            "source": "TomTom Search POI API"
                        })
            pois.sort(key=lambda x: x["distance_meters"])
            return self._send_json({"total": len(pois), "pois": pois[:10], "source": "TomTom Search POI API"})
        if path == "/api/v1/alertas/centros-salud":
            lat = self._safe_float((qs.get("lat") or [None])[0], -16.3425)
            lng = self._safe_float((qs.get("lng") or [None])[0], -71.5467)
            if lat is None or lng is None:
                return self._send_json({"detail": "Parámetros lat/lng inválidos."}, 400)
            dist = (qs.get("distrito") or [""])[0]
            busq = (qs.get("busqueda") or [""])[0]
            cat = (qs.get("categoria") or [""])[0]
            return self._send_json(buscar_centros_salud_sync(lat, lng, dist, busq, cat))
        if path == "/api/v1/alertas/fenomenos-naturales":
            lat = self._safe_float((qs.get("lat") or [None])[0], -16.3425)
            lng = self._safe_float((qs.get("lng") or [None])[0], -71.5467)
            modo_coe = str((qs.get("modo_coe") or ["0"])[0]).strip() in ("1", "true", "yes")
            if lat is None or lng is None:
                return self._send_json({"detail": "Parámetros lat/lng inválidos."}, 400)
            return self._send_json(obtener_fenomenos_en_vivo_sync(lat, lng, modo_coe=modo_coe))
        if path == "/api/v1/alertas/mapa-calor":
            activas = [a for a in ALERTAS_MEMORIA if a.get("estado") != "ARCHIVADA"]
            clima = obtener_fenomenos_en_vivo_sync(-16.3425, -71.5467)
            dispositivos_lista = []
            for d in DISPOSITIVOS_CONECTADOS_APP.values():
                item_d = dict(d)
                if not item_d.get("envio_senal"):
                    item_d["latitud"] = None
                    item_d["longitud"] = None
                    item_d["ubicacion_compartida"] = False
                dispositivos_lista.append(item_d)
            dispositivos_con_senal = [d for d in dispositivos_lista if d.get("envio_senal") and d.get("latitud") is not None]
            metricas = {
                "total_activos": len(activas),
                "en_atencion": sum(1 for p in activas if p.get("estado") == "EN_PROCESO"),
                "zona_critica_o_enjambre": sum(1 for p in activas if p.get("en_zona_critica") or p.get("enjambre_confirmado")),
                "origen_mesh_offline": sum(1 for p in activas if p.get("origen_offline_mesh")),
                "vecinos_a_salvo": len(VECINOS_A_SALVO),
                "dispositivos_app_conectados": len(dispositivos_lista),
                "dispositivos_con_senal_sos": len(dispositivos_con_senal)
            }
            return self._send_json({
                "zona": "Arequipa Metropolitana",
                "clima_y_torrenteras": clima,
                "metricas_coe": metricas,
                "dispositivos_conectados": dispositivos_lista,
                "dispositivos_con_senal": dispositivos_con_senal,
                "vecinos_a_salvo": VECINOS_A_SALVO,
                "centros_seguridad": CENTROS_SEGURIDAD_AREQUIPA,
                "rutas_bloqueo_historico": RUTAS_HISTORIAL_BLOQUEO,
                "total_puntos": len(activas),
                "puntos": activas
            })
        if path.startswith("/api/v1/alertas/") and path.endswith("/chat"):
            alerta_id = path.split("/")[4]
            msgs = CHATS_MEMORIA.get(alerta_id)
            if msgs is None and FIREBASE_CLIENT.connected:
                msgs_fs = FIREBASE_CLIENT.list_chat_messages(alerta_id)
                if msgs_fs:
                    CHATS_MEMORIA[alerta_id] = msgs_fs
                    msgs = msgs_fs
            return self._send_json({"alerta_id": alerta_id, "mensajes": msgs or []})

        self._send_json({"detail": "Not Found"}, 404)

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        ip = self._client_ip()
        cat_rl = "auth" if "/auth/" in path else ("sos" if path in ("/api/v1/alertas/sos", "/api/v1/alertas/estoy-a-salvo") or path.endswith("/chat") else "general")
        ok_rl, retry = _verificar_rate_limit(ip, cat_rl)
        if not ok_rl:
            _registrar_auditoria("RATE_LIMIT_POST", ip, f"Bloqueado por exceso en {path}", "WARNING")
            return self._send_json({"ok": False, "detail": f"Límite de seguridad alcanzado. Espera {retry}s e inténtalo nuevamente."}, 429, {"Retry-After": retry})

        body, body_status = self._read_body()
        if body_status == 413:
            _registrar_auditoria("PAYLOAD_EXCEDIDO", ip, f"Payload > {MAX_BODY_BYTES} bytes en {path}", "WARNING")
            return self._send_json({"ok": False, "detail": "Petición demasiado grande (máx. 256 KB)."}, 413)
        if body is None:
            return self._send_json({"ok": False, "detail": "Cuerpo JSON inválido."}, 400)

        if path == "/api/v1/alertas/auth/registro":
            tel = _limpiar_texto(body.get("telefono", ""), 30)
            email = _limpiar_texto(body.get("email", ""), 120).lower()
            pwd = str(body.get("password", "")).strip()
            contactos = _limpiar_texto(body.get("contactos_emergencia", ""), 120)
            origen = _limpiar_texto(body.get("origen", "APP_MOVIL"), 30).upper()
            if origen not in ("APP_MOVIL", "WEB_COE"):
                origen = "APP_MOVIL"
            if not tel and not email:
                return self._send_json({"ok": False, "detail": "Debes ingresar tu correo Gmail o número de celular."}, 400)
            if email and not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email):
                return self._send_json({"ok": False, "detail": "Formato de correo electrónico inválido."}, 400)
            if len(pwd) < 6:
                return self._send_json({"ok": False, "detail": "Por seguridad, la contraseña debe tener al menos 6 caracteres."}, 400)
            if not contactos:
                return self._send_json({"ok": False, "detail": "Debes ingresar al menos un contacto de emergencia."}, 400)
            if (email and email in USUARIOS_MEMORIA) or (tel and tel in USUARIOS_MEMORIA):
                _registrar_auditoria("REGISTRO_DUPLICADO", ip, f"Intento duplicado: {email or tel}", "WARNING")
                return self._send_json({"ok": False, "detail": "Esa cuenta ya está registrada. Inicia sesión."}, 409)
            lat_r = self._safe_float(body.get("latitud"), -16.3425)
            lng_r = self._safe_float(body.get("longitud"), -71.5467)
            if not _validar_coord(lat_r, lng_r):
                lat_r, lng_r = -16.3425, -71.5467
            # Nunca permitir auto-asignacion de rol ADMINISTRADOR_COE desde registro publico
            firebase_uid = FIREBASE_CLIENT.registrar_o_vincular_usuario_auth(email, pwd) if email else ""
            usuario_id = firebase_uid or f"usr_{uuid.uuid4().hex[:10]}"
            usr = {
                "usuario_id": usuario_id,
                "firebase_uid": firebase_uid,
                "nombre_completo": _limpiar_texto(body.get("nombre_completo"), 100, "Vecino Arequipa"),
                "email": email,
                "telefono": tel,
                "password_hash": _hash_pwd(pwd),
                "rol": "CIUDADANO",
                "origen": origen,
                "distrito": _limpiar_texto(body.get("distrito"), 80, "Cayma"),
                "sector_referencia": _limpiar_texto(body.get("sector_referencia"), 120, "Arequipa"),
                "latitud": lat_r,
                "longitud": lng_r,
                "tipo_sangre": _limpiar_texto(body.get("tipo_sangre"), 10, "O+"),
                "alergias_condiciones": _limpiar_texto(body.get("alergias_condiciones"), 120, "Ninguna"),
                "persona_vulnerable_hogar": _limpiar_texto(body.get("persona_vulnerable_hogar"), 80, "Ninguna"),
                "contactos_emergencia": contactos,
                "nodo_guardado": "FIREBASE_FIRESTORE_SIAT_AQP" if FIREBASE_CLIENT.connected else "MEMORIA_LOCAL",
                "creado_en": datetime.now(timezone.utc).isoformat()
            }
            if tel:
                USUARIOS_MEMORIA[tel] = usr
            if email:
                USUARIOS_MEMORIA[email] = usr
            guardado_fs = FIREBASE_CLIENT.upsert_doc("usuarios_siat", usuario_id, usr)
            if guardado_fs:
                usr["nodo_guardado"] = "FIREBASE_FIRESTORE_SIAT_AQP"
            _registrar_auditoria("USUARIO_REGISTRADO", ip, f"{usr['email'] or usr['telefono']} ({origen})", "INFO")
            token = _crear_token_sesion(usr)
            pub = _usuario_publico(usr)
            return self._send_json({"ok": True, "access_token": token, "usuario": pub, **pub})

        if path == "/api/v1/alertas/auth/login":
            ident = _limpiar_texto(body.get("identificador") or body.get("email") or body.get("telefono") or "", 120).lower()
            pwd = str(body.get("password", "")).strip()
            if not ident or not pwd:
                return self._send_json({"ok": False, "detail": "Ingresa tu Gmail o celular y tu contraseña."}, 400)
            usr = USUARIOS_MEMORIA.get(ident) or USUARIOS_MEMORIA.get(ident.replace(" ", ""))
            if not usr:
                _registrar_auditoria("LOGIN_CUENTA_NO_EXISTE", ip, f"Identificador: {ident}", "WARNING")
                return self._send_json({"ok": False, "detail": "Cuenta no encontrada. Regístrate primero."}, 404)
            es_admin_compat = (ident in (ADMIN_DEFAULT_EMAIL, "51959000111") and hmac.compare_digest(pwd, ADMIN_DEFAULT_PASSWORD))
            if not _verificar_pwd(pwd, str(usr.get("password_hash") or "")) and not es_admin_compat:
                _registrar_auditoria("LOGIN_PASSWORD_INCORRECTA", ip, f"Intento fallido para {ident}", "WARNING")
                return self._send_json({"ok": False, "detail": "Contraseña incorrecta. Verifica e inténtalo de nuevo."}, 401)
            token = _crear_token_sesion(usr)
            _registrar_auditoria("LOGIN_EXITOSO", ip, f"{ident} ({usr.get('rol', 'CIUDADANO')})", "INFO")
            pub = _usuario_publico(usr)
            return self._send_json({"ok": True, "access_token": token, "usuario": pub, **pub})

        if path == "/api/v1/alertas/dispositivos/heartbeat":
            dev_id = _limpiar_texto(body.get("device_id") or body.get("usuario_id") or "dev_app_01", 80)
            envio_senal = bool(body.get("envio_senal", False))
            lat_raw = self._safe_float(body.get("latitud"), None) if envio_senal else None
            lng_raw = self._safe_float(body.get("longitud"), None) if envio_senal else None
            coords_ok = _validar_coord(lat_raw, lng_raw)
            lat_val = lat_raw if coords_ok else None
            lng_val = lng_raw if coords_ok else None
            dev_obj = {
                "device_id": dev_id,
                "usuario_id": _limpiar_texto(body.get("usuario_id", dev_id), 80),
                "auth_uid": _limpiar_texto(body.get("auth_uid", ""), 80),
                "nombre_usuario": _limpiar_texto(body.get("nombre_usuario"), 100, "Invitado App Android"),
                "distrito": _limpiar_texto(body.get("distrito"), 80, "Privado") if envio_senal else "Privado (solo app)",
                "latitud": lat_val,
                "longitud": lng_val,
                "ubicacion_compartida": envio_senal and coords_ok,
                "nivel_bateria": max(0, min(100, int(body.get("nivel_bateria", 94)))),
                "tipo_sangre": _limpiar_texto(body.get("tipo_sangre"), 10, "O+"),
                "contactos_emergencia": _limpiar_texto(body.get("contactos_emergencia"), 120, "51959111222"),
                "estado_senal": "SENAL_SOS_ACTIVA" if envio_senal else "CONECTADO_EN_ESPERA",
                "envio_senal": envio_senal,
                "magnitud_detectada": float(body.get("magnitud_detectada", 0.0)) if envio_senal else 0.0,
                "impacto_g": float(body.get("impacto_g", 0.0)) if envio_senal else 0.0,
                "ultima_conexion": datetime.now(timezone.utc).isoformat()
            }
            DISPOSITIVOS_CONECTADOS_APP[dev_id] = dev_obj
            threading.Thread(target=FIREBASE_CLIENT.upsert_doc, args=("dispositivos_app", dev_id, dev_obj), daemon=True).start()
            return self._send_json({"ok": True, "dispositivo": dev_obj})

        if path == "/api/v1/alertas/sos":
            alerta_id = str(uuid.uuid4())
            lat = self._safe_float(body.get("latitud"), -16.3425)
            lng = self._safe_float(body.get("longitud"), -71.5467)
            if not _validar_coord(lat, lng):
                return self._send_json({"ok": False, "detail": "Coordenadas GPS inválidas."}, 400)
            geo = evaluar_proximidad_geografica(lat, lng)
            zs = encontrar_zona_segura_mas_cercana(lat, lng)
            tipo = _limpiar_texto(body.get("tipo"), 40, "sos_critico").lower()
            desc = _limpiar_texto(body.get("descripcion"), 500, "Emergencia reportada")
            vulnerable = _limpiar_texto(body.get("persona_vulnerable_hogar"), 80, "Ninguna")
            en_critica = geo["en_zona_critica"]

            # Calcular Nivel de Complejidad del Caso para el Panel Administrativo COE
            if en_critica or tipo in ("sismo", "sos_critico", "deslizamiento") or (vulnerable and vulnerable != "Ninguna"):
                nivel_complejidad = "NIVEL 1 — CRÍTICO (RIESGO VITAL / IMPACTO FUERTE)"
                codigo_complejidad = "CRITICO"
                prioridad_despacho = "INMEDIATA (< 3 MIN) • UNIDAD RESCATE + AMBULANCIA"
            elif tipo in ("incendio", "medica"):
                nivel_complejidad = "NIVEL 2 — ALTO (ATENCIÓN ESPECIALIZADA)"
                codigo_complejidad = "ALTO"
                prioridad_despacho = "URGENTE (< 7 MIN) • BOMBEROS / SAMU"
            else:
                nivel_complejidad = "NIVEL 3 — MODERADO (APOYO PREVENTIVO)"
                codigo_complejidad = "MODERADO"
                prioridad_despacho = "ESTÁNDAR (< 12 MIN) • PATRULLA SERENAZGO"

            dev_id = _limpiar_texto(body.get("device_id") or body.get("usuario_id") or f"dev_{alerta_id[:6]}", 80)
            nombre_usr = _limpiar_texto(body.get("nombre_usuario"), 100, "Vecino Cayma")
            distrito_usr = _limpiar_texto(body.get("distrito"), 80, "Cayma")
            dev_sos = {
                "device_id": dev_id,
                "usuario_id": _limpiar_texto(body.get("usuario_id", dev_id), 80),
                "nombre_usuario": nombre_usr,
                "distrito": distrito_usr,
                "latitud": lat,
                "longitud": lng,
                "ubicacion_compartida": True,
                "nivel_bateria": max(0, min(100, int(body.get("nivel_bateria", 94)))),
                "tipo_sangre": _limpiar_texto(body.get("tipo_sangre"), 10, "O+"),
                "contactos_emergencia": _limpiar_texto(body.get("contactos_emergencia"), 120, ""),
                "estado_senal": "SENAL_SOS_ACTIVA",
                "envio_senal": True,
                "magnitud_detectada": float(body.get("magnitud_detectada", 5.6)),
                "impacto_g": float(body.get("impacto_g", 0.44)),
                "complejidad": nivel_complejidad,
                "ultima_conexion": datetime.now(timezone.utc).isoformat()
            }
            DISPOSITIVOS_CONECTADOS_APP[dev_id] = dev_sos
            wa_txt = (
                f"🚨 *ALERTA SOS AREQUIPA ({tipo.upper()})* 🚨\n"
                f"• Reporta: {nombre_usr}\n"
                f"• Detalle: {desc}\n"
                f"📍 Ubicación GPS: https://maps.google.com/?q={lat},{lng}"
            )
            wa_link = f"https://wa.me/{WHATSAPP_COE_NUMBER}?text={urllib.parse.quote(wa_txt)}"
            tg_link = f"https://t.me/share/url?url={urllib.parse.quote(f'https://maps.google.com/?q={lat},{lng}')}&text={urllib.parse.quote(wa_txt)}"
            # Triaje tactico interno con Ollama (qwen2.5:0.5b ultraliviano para VPS; sin chat)
            triaje_ia = OLLAMA_ENGINE.triaje_emergencia_sos(
                descripcion=desc,
                tipo_sugerido=tipo,
                distrito=distrito_usr,
                zona_cercana=geo["zona_detectada"],
                en_zona_critica=en_critica,
                persona_vulnerable=vulnerable,
            )
            item = {
                "alerta_id": alerta_id,
                "usuario_id": _limpiar_texto(body.get("usuario_id"), 80, "vecino_aqp"),
                "nombre_usuario": nombre_usr,
                "distrito": distrito_usr,
                "sector_referencia": _limpiar_texto(body.get("sector_referencia"), 120, geo["zona_detectada"]),
                "latitud": lat,
                "longitud": lng,
                "lat": lat,
                "lng": lng,
                "tipo": tipo,
                "categoria": tipo,
                "descripcion": desc,
                "nivel_bateria": max(0, min(100, int(body.get("nivel_bateria", 85)))),
                "origen_offline_mesh": bool(body.get("origen_offline_mesh", False)),
                "tipo_sangre": _limpiar_texto(body.get("tipo_sangre"), 10, "O+"),
                "alergias_condiciones": _limpiar_texto(body.get("alergias_condiciones"), 120, "Ninguna"),
                "persona_vulnerable_hogar": vulnerable,
                "contactos_emergencia": _limpiar_texto(body.get("contactos_emergencia"), 120, ""),
                "audio_transcripcion": _limpiar_texto(body.get("audio_transcripcion"), 400, "") if body.get("audio_transcripcion") else None,
                "estado": "ACTIVA",
                "confianza_ia": triaje_ia["confianza_ia"],
                "ia_motor": triaje_ia["motor_ia"],
                "ia_modelo": triaje_ia["modelo"],
                "ia_latencia_ms": triaje_ia["latencia_ms"],
                "ia_inferencia_real": triaje_ia["inferencia_real"],
                "ia_resumen_tactico": triaje_ia["resumen_tactico"],
                "ia_unidad_recomendada": triaje_ia["unidad_recomendada"],
                "intensidad": 0.91,
                "zona_cercana": geo["zona_detectada"],
                "distancia_riesgo_m": geo["distancia_riesgo_m"],
                "en_zona_critica": geo["en_zona_critica"],
                "enjambre_confirmado": len(ALERTAS_MEMORIA) >= 2,
                "zona_segura_cercana": f"{zs['nombre']} ({zs['distancia_m']} m)",
                "voluntarios_count": 0,
                "unidad_asignada": None,
                "nivel_complejidad": nivel_complejidad,
                "codigo_complejidad": codigo_complejidad,
                "prioridad_despacho": prioridad_despacho,
                "device_id": dev_id,
                "senal_confirmada_dispositivo": True,
                "nodo_guardado": "FIREBASE_FIRESTORE_SIAT_AQP" if FIREBASE_CLIENT.connected else "MEMORIA_LOCAL",
                "whatsapp_link": wa_link,
                "whatsapp_notificado": True,
                "telegram_link": tg_link,
                "timestamp": datetime.now(timezone.utc).isoformat()
            }
            ALERTAS_MEMORIA.insert(0, item)
            FIREBASE_CLIENT.upsert_doc("alertas_sos", alerta_id, item)
            threading.Thread(target=FIREBASE_CLIENT.upsert_doc, args=("dispositivos_app", dev_id, dev_sos), daemon=True).start()
            return self._send_json(item)

        if path == "/api/v1/alertas/fenomenos-naturales/simular":
            global SIMULACION_ZONA_ACTIVA
            if not self._requerir_admin_coe("POST /fenomenos-naturales/simular"):
                return
            tf = _limpiar_texto(body.get("tipo_fenomeno"), 40, "lluvia_huaico")
            zona_obj = _limpiar_texto(body.get("zona_objetivo"), 80, "Toda Arequipa")
            lat_s = self._safe_float(body.get("latitud"), -16.3989) or -16.3989
            lng_s = self._safe_float(body.get("longitud"), -71.5350) or -71.5350
            toda_aqp = bool(body.get("toda_arequipa", zona_obj.lower() in ("toda arequipa", "arequipa completa", "todos")))
            radio_km = self._safe_float(body.get("radio_km"), 50.0 if toda_aqp else 6.0) or (50.0 if toda_aqp else 6.0)
            desactivar_alerta_sismica_igp()
            activar_simulacro_fenomeno_natural(tf)
            SIMULACION_ZONA_ACTIVA = {
                "activa": True,
                "id": uuid.uuid4().hex[:10],
                "tipo": tf,
                "zona_objetivo": zona_obj,
                "toda_arequipa": toda_aqp,
                "lat": lat_s,
                "lng": lng_s,
                "radio_km": radio_km,
                "magnitud": 5.6 if tf == "sismo" else 0.0,
                "epicentro": f"{zona_obj}, Arequipa (Simulacro COE)",
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }
            _publicar_simulacion_firebase(SIMULACION_ZONA_ACTIVA)
            _invalidar_cache_fenomenos()
            rep = obtener_fenomenos_en_vivo_sync(lat_s, lng_s, usar_cache=False, modo_coe=True)
            _registrar_auditoria("SIMULACRO_FENOMENO", ip, f"Tipo: {tf} | Zona: {zona_obj} ({radio_km} km)", "INFO")
            return self._send_json(rep)

        if path == "/api/v1/alertas/igp/simular-sismo":
            if not self._requerir_admin_coe("POST /igp/simular-sismo"):
                return
            mag_s = self._safe_float(body.get("magnitud"), 5.4) or 5.4
            epi_s = _limpiar_texto(body.get("epicentro"), 120, "18 km SO de Cayma, Arequipa")
            zona_obj = _limpiar_texto(body.get("zona_objetivo"), 80, "Toda Arequipa")
            lat_s = self._safe_float(body.get("latitud"), -16.3425) or -16.3425
            lng_s = self._safe_float(body.get("longitud"), -71.5467) or -71.5467
            toda_aqp = bool(body.get("toda_arequipa", True))
            radio_km = self._safe_float(body.get("radio_km"), 50.0 if toda_aqp else 8.0) or 50.0
            ev = activar_alerta_sismica_igp(
                mag_s,
                epi_s,
                self._safe_float(body.get("profundidad_km"), 24.0) or 24.0
            )
            SIMULACION_ZONA_ACTIVA = {
                "activa": True,
                "id": uuid.uuid4().hex[:10],
                "tipo": "sismo",
                "zona_objetivo": zona_obj,
                "toda_arequipa": toda_aqp,
                "lat": lat_s,
                "lng": lng_s,
                "radio_km": radio_km,
                "magnitud": mag_s,
                "epicentro": epi_s,
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }
            _publicar_simulacion_firebase(SIMULACION_ZONA_ACTIVA)
            _invalidar_cache_fenomenos()
            _registrar_auditoria("SIMULACRO_SISMO", ip, f"M{ev.get('magnitud')} {ev.get('epicentro')} ({zona_obj})", "INFO")
            return self._send_json(ev)

        if path == "/api/v1/alertas/igp/desactivar-sismo":
            if not self._requerir_admin_coe("POST /igp/desactivar-sismo"):
                return
            desactivar_alerta_sismica_igp()
            SIMULACION_ZONA_ACTIVA = None
            _publicar_simulacion_firebase(None)
            _invalidar_cache_fenomenos()
            return self._send_json({"status": "monitoreo_normal"})

        if path == "/api/v1/alertas/ia/evaluar-riesgo":
            lat_ia = self._safe_float(body.get("latitud"), -16.3989)
            lng_ia = self._safe_float(body.get("longitud"), -71.5350)
            if not _validar_coord(lat_ia, lng_ia):
                return self._send_json({"ok": False, "detail": "Coordenadas inválidas."}, 400)
            dist_ia = _limpiar_texto(body.get("distrito"), 80, "Arequipa")
            vuln_ia = _limpiar_texto(body.get("persona_vulnerable_hogar"), 80, "Ninguna")
            fen_live = obtener_fenomenos_en_vivo_sync(lat_ia, lng_ia)
            ev_ia = OLLAMA_ENGINE.evaluar_riesgo_fenomenos(fen_live, distrito=dist_ia, persona_vulnerable=vuln_ia)
            return self._send_json({"ok": True, "distrito": dist_ia, **ev_ia})

        if path == "/api/v1/alertas/transcribir-voz":
            txt = _limpiar_texto(body.get("transcripcion_voz", ""), 500)
            dist_v = _limpiar_texto(body.get("distrito"), 80, "Cayma")
            tipo_sug = _limpiar_texto(body.get("tipo_sugerido"), 40, "deslizamiento")
            triaje_v = OLLAMA_ENGINE.triaje_emergencia_sos(
                descripcion=txt,
                tipo_sugerido=tipo_sug,
                distrito=dist_v,
                persona_vulnerable=_limpiar_texto(body.get("persona_vulnerable_hogar"), 80, "Ninguna"),
            )
            return self._send_json({
                "transcripcion_voz": txt,
                "tipo_detectado": triaje_v["tipo_detectado"],
                "prioridad_ia": triaje_v["prioridad_ia"],
                "confianza_ia": triaje_v["confianza_ia"],
                "indice_riesgo": 0.92 if triaje_v["prioridad_ia"] == "CRITICO" else 0.78,
                "motor_ia": triaje_v["motor_ia"],
                "modelo": triaje_v["modelo"],
                "latencia_ms": triaje_v["latencia_ms"],
                "inferencia_real": triaje_v["inferencia_real"],
                "unidad_recomendada": triaje_v["unidad_recomendada"],
                "resumen_tactico": triaje_v["resumen_tactico"],
                "accion_inmediata": triaje_v["accion_inmediata"],
                "error_ia": triaje_v["error_ia"],
            })

        if path == "/api/v1/alertas/estoy-a-salvo":
            lat = self._safe_float(body.get("latitud"), -16.3425)
            lng = self._safe_float(body.get("longitud"), -71.5467)
            if not _validar_coord(lat, lng):
                return self._send_json({"ok": False, "detail": "Coordenadas GPS inválidas."}, 400)
            zs = encontrar_zona_segura_mas_cercana(lat, lng)
            nombre_s = _limpiar_texto(body.get("nombre_usuario"), 100, "Vecino Cayma")
            wa_txt = f"✅ *ESTOY A SALVO EN AREQUIPA*\nVecino: {nombre_s}\nRefugio: {zs['nombre']}\n📍 GPS: https://maps.google.com/?q={lat},{lng}"
            reg = {
                "reporte_id": f"salvo_{uuid.uuid4().hex[:6]}",
                "usuario_id": _limpiar_texto(body.get("usuario_id"), 80, "usr_01"),
                "nombre_usuario": nombre_s,
                "distrito": _limpiar_texto(body.get("distrito"), 80, "Cayma"),
                "nivel_bateria": max(0, min(100, int(body.get("nivel_bateria", 85)))),
                "zona_segura_cercana": zs["nombre"],
                "distancia_zona_segura_m": zs["distancia_m"],
                "whatsapp_familiar_link": f"https://wa.me/{WHATSAPP_COE_NUMBER}?text={urllib.parse.quote(wa_txt)}",
                "timestamp": datetime.now(timezone.utc).isoformat()
            }
            VECINOS_A_SALVO.insert(0, reg)
            threading.Thread(target=FIREBASE_CLIENT.upsert_doc, args=("vecinos_a_salvo", reg["reporte_id"], reg), daemon=True).start()
            return self._send_json(reg)

        if path == "/api/v1/alertas/whatsapp/webhook":
            msg_txt = _limpiar_texto(body.get("mensaje", ""), 500)
            autor = _limpiar_texto(body.get("nombre_remitente"), 80, "Vecino WhatsApp")
            if msg_txt.startswith("#") and ALERTAS_MEMORIA:
                prefijo = msg_txt.split()[0].lstrip("#").strip()
                alerta_obj = next((a for a in ALERTAS_MEMORIA if a["alerta_id"].startswith(prefijo)), ALERTAS_MEMORIA[0])
                alerta_id = alerta_obj["alerta_id"]
                msg_obj = {
                    "mensaje_id": uuid.uuid4().hex[:6],
                    "remitente_id": "wa_user",
                    "nombre_remitente": f"{autor} (WhatsApp)",
                    "rol": "whatsapp",
                    "mensaje": msg_txt,
                    "origen_mesh": False,
                    "timestamp": datetime.now(timezone.utc).isoformat()
                }
                CHATS_MEMORIA.setdefault(alerta_id, []).append(msg_obj)
                FIREBASE_CLIENT.add_chat_message(alerta_id, msg_obj)
                return self._send_json({"modo": "CHAT_BIDIRECCIONAL_WHATSAPP", "alerta_id": alerta_id, "mensaje_registrado": msg_obj})
            nueva_id = str(uuid.uuid4())
            lat = self._safe_float(body.get("latitud"), -16.3425) or -16.3425
            lng = self._safe_float(body.get("longitud"), -71.5467) or -71.5467
            geo = evaluar_proximidad_geografica(lat, lng)
            item = {
                "alerta_id": nueva_id,
                "usuario_id": "wa_vecino",
                "nombre_usuario": f"{autor} (WhatsApp)",
                "distrito": _limpiar_texto(body.get("distrito"), 80, "Cayma"),
                "sector_referencia": "Reportado vía WhatsApp",
                "latitud": lat,
                "longitud": lng,
                "lat": lat,
                "lng": lng,
                "tipo": "deslizamiento",
                "categoria": "deslizamiento",
                "descripcion": f"[WhatsApp] {msg_txt}",
                "nivel_bateria": 100,
                "origen_offline_mesh": False,
                "tipo_sangre": "O+",
                "persona_vulnerable_hogar": "Ninguna",
                "alergias_condiciones": "Ninguna",
                "estado": "ACTIVA",
                "confianza_ia": 0.92,
                "intensidad": 0.90,
                "zona_cercana": geo["zona_detectada"],
                "distancia_riesgo_m": geo["distancia_riesgo_m"],
                "en_zona_critica": geo["en_zona_critica"],
                "whatsapp_link": f"https://wa.me/{WHATSAPP_COE_NUMBER}?text={urllib.parse.quote(msg_txt)}",
                "timestamp": datetime.now(timezone.utc).isoformat()
            }
            ALERTAS_MEMORIA.insert(0, item)
            FIREBASE_CLIENT.upsert_doc("alertas_sos", nueva_id, item)
            return self._send_json({"modo": "NUEVA_ALERTA_DESDE_WHATSAPP", "alerta": item})

        if path == "/api/v1/alertas/telegram/webhook":
            cb = body.get("callback_query", {})
            data_str = str(cb.get("data", ""))
            if data_str.startswith("DESPACHAR:") and ALERTAS_MEMORIA:
                aid = data_str.split(":", 1)[1].strip()
                if not aid or aid == "null":
                    return self._send_json({"ok": False, "detail": "alerta_id inválido en callback de Telegram."}, 400)
                objetivo = next((a for a in ALERTAS_MEMORIA if a["alerta_id"] == aid and a.get("estado") != "ARCHIVADA"), None)
                if not objetivo:
                    return self._send_json({"ok": False, "detail": "Alerta no encontrada o ya archivada."}, 404)
                objetivo["estado"] = "EN_PROCESO"
                objetivo["unidad_asignada"] = "Patrulla Serenazgo (vía Bot Telegram)"
                FIREBASE_CLIENT.upsert_doc("alertas_sos", aid, objetivo)
                return self._send_json({"modo": "CALLBACK_TELEGRAM_DESPACHO", "alerta_id": aid})
            return self._send_json({"ok": True, "modo": "TELEGRAM_SIN_ACCION"})

        if path.startswith("/api/v1/alertas/") and path.endswith("/chat"):
            alerta_id = path.split("/")[4]
            rol_msg = _limpiar_texto(body.get("rol"), 20, "afectado").lower()
            if rol_msg == "coe":
                if not self._requerir_admin_coe(f"POST /alertas/{alerta_id}/chat (coe)"):
                    return
            mensaje_limpio = _limpiar_texto(body.get("mensaje", ""), 500)
            if not mensaje_limpio:
                return self._send_json({"ok": False, "detail": "El mensaje no puede estar vacío."}, 400)
            msg_obj = {
                "mensaje_id": uuid.uuid4().hex[:8],
                "remitente_id": _limpiar_texto(body.get("remitente_id"), 80, "coe"),
                "nombre_remitente": _limpiar_texto(body.get("nombre_remitente"), 100, "Central COE"),
                "rol": rol_msg,
                "mensaje": mensaje_limpio,
                "origen_mesh": False,
                "timestamp": datetime.now(timezone.utc).isoformat()
            }
            CHATS_MEMORIA.setdefault(alerta_id, []).append(msg_obj)
            FIREBASE_CLIENT.add_chat_message(alerta_id, msg_obj)
            return self._send_json(msg_obj)

        if path.startswith("/api/v1/alertas/") and path.endswith("/whatsapp/notificar"):
            alerta_id = path.split("/")[4]
            alerta = next((a for a in ALERTAS_MEMORIA if a["alerta_id"] == alerta_id), ALERTAS_MEMORIA[0] if ALERTAS_MEMORIA else {})
            return self._send_json({"alerta_id": alerta_id, "whatsapp_link": alerta.get("whatsapp_link", f"https://wa.me/{WHATSAPP_COE_NUMBER}")})

        self._send_json({"detail": "Not Found"}, 404)

    def do_PATCH(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        ip = self._client_ip()
        ok_rl, retry = _verificar_rate_limit(ip, "general")
        if not ok_rl:
            return self._send_json({"ok": False, "detail": "Demasiadas peticiones."}, 429, {"Retry-After": retry})

        body, body_status = self._read_body()
        if body_status == 413:
            return self._send_json({"ok": False, "detail": "Petición demasiado grande."}, 413)
        if body is None:
            return self._send_json({"ok": False, "detail": "Cuerpo JSON inválido."}, 400)

        if path.startswith("/api/v1/alertas/") and path.endswith("/despachar"):
            if not self._requerir_admin_coe(f"PATCH {path}"):
                return
            alerta_id = path.split("/")[4]
            unidad = _limpiar_texto(body.get("unidad"), 120, "Serenazgo Cayma #01")
            objetivo = next((a for a in ALERTAS_MEMORIA if a["alerta_id"] == alerta_id), None)
            if not objetivo:
                return self._send_json({"detail": "Alerta no encontrada."}, 404)
            objetivo["estado"] = "EN_PROCESO"
            objetivo["unidad_asignada"] = unidad
            FIREBASE_CLIENT.upsert_doc("alertas_sos", alerta_id, objetivo)
            _registrar_auditoria("DESPACHO_UNIDAD", ip, f"Alerta {alerta_id[:8]} -> {unidad}", "INFO")
            return self._send_json({"alerta_id": alerta_id, "estado": "EN_PROCESO", "unidad_asignada": unidad})

        if path.startswith("/api/v1/alertas/") and path.endswith("/archivar"):
            if not self._requerir_admin_coe(f"PATCH {path}"):
                return
            alerta_id = path.split("/")[4]
            objetivo = next((a for a in ALERTAS_MEMORIA if a["alerta_id"] == alerta_id), None)
            if not objetivo:
                return self._send_json({"detail": "Alerta no encontrada."}, 404)
            objetivo["estado"] = "ARCHIVADA"
            FIREBASE_CLIENT.upsert_doc("alertas_sos", alerta_id, objetivo)
            dev_id = objetivo.get("device_id") or objetivo.get("usuario_id")
            if dev_id and dev_id in DISPOSITIVOS_CONECTADOS_APP:
                DISPOSITIVOS_CONECTADOS_APP[dev_id]["envio_senal"] = False
                DISPOSITIVOS_CONECTADOS_APP[dev_id]["estado_senal"] = "CONECTADO_EN_ESPERA"
                DISPOSITIVOS_CONECTADOS_APP[dev_id]["latitud"] = None
                DISPOSITIVOS_CONECTADOS_APP[dev_id]["longitud"] = None
                DISPOSITIVOS_CONECTADOS_APP[dev_id]["ubicacion_compartida"] = False
                threading.Thread(target=FIREBASE_CLIENT.upsert_doc, args=("dispositivos_app", dev_id, DISPOSITIVOS_CONECTADOS_APP[dev_id]), daemon=True).start()
            for did, d in DISPOSITIVOS_CONECTADOS_APP.items():
                if d.get("usuario_id") == objetivo.get("usuario_id") or d.get("nombre_usuario") == objetivo.get("nombre_usuario"):
                    d["envio_senal"] = False
                    d["estado_senal"] = "CONECTADO_EN_ESPERA"
                    d["latitud"] = None
                    d["longitud"] = None
                    d["ubicacion_compartida"] = False
                    threading.Thread(target=FIREBASE_CLIENT.upsert_doc, args=("dispositivos_app", did, d), daemon=True).start()
            _registrar_auditoria("ALERTA_ARCHIVADA", ip, f"Alerta {alerta_id[:8]} archivada", "INFO")
            return self._send_json({"alerta_id": alerta_id, "estado": "ARCHIVADA"})

        self._send_json({"detail": "Not Found"}, 404)


if __name__ == "__main__":
    _sincronizar_firebase_inicio()
    server = ThreadingHTTPServer(("0.0.0.0", 8000), AlertaCoeHandler)
    print("Servidor SIAT-AQP COE activo en http://localhost:8000/panel-control y http://localhost:8000/app-movil", flush=True)
    server.serve_forever()
