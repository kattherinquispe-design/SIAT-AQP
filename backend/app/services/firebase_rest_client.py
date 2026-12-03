"""
Cliente ligero y thread-safe de Firebase Authentication + Cloud Firestore REST API
para el proyecto SIAT-AQP (sin dependencias pip externas; 100% Python stdlib).

Sincroniza en la nube:
- directorio_emergencia: Hospitales, Comisarias PNP y Bomberos reales (Arequipa + todo Peru)
- usuarios_siat: Cuentas registradas desde la Web COE y la App Android (con hash PBKDF2)
- alertas_sos: Alertas SOS en tiempo real
- dispositivos_app: Estado de dispositivos conectados (con privacidad GPS)
- chats_sos/{alertaId}/mensajes: Chat bidireccional en vivo COE <-> App
- vecinos_a_salvo: Reportes de ciudadanos a salvo
- auditoria_seguridad: Registro de eventos de seguridad
"""

from __future__ import annotations

import json
import os
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def cargar_variables_env(base_dir: Path) -> dict[str, str]:
    valores: dict[str, str] = {}
    for env_path in (base_dir / ".env", base_dir.parent / ".env"):
        if not env_path.exists():
            continue
        try:
            for raw_line in env_path.read_text(encoding="utf-8-sig").splitlines():
                line = raw_line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                k = k.strip()
                v = v.strip().strip('"').strip("'")
                if k and k not in valores:
                    valores[k] = v
        except Exception:
            pass
    for k, v in os.environ.items():
        if v:
            valores[k] = v
    return valores


def _slug_doc_id(raw: str) -> str:
    s = re.sub(r"[^a-zA-Z0-9_\-.@]", "_", str(raw or "").strip())
    s = re.sub(r"_+", "_", s).strip("_")
    return (s[:120] or f"doc_{int(time.time() * 1000)}")


def _py_to_fs_value(val: Any) -> dict[str, Any]:
    if val is None:
        return {"nullValue": None}
    if isinstance(val, bool):
        return {"booleanValue": val}
    if isinstance(val, int):
        return {"integerValue": str(val)}
    if isinstance(val, float):
        return {"doubleValue": val}
    if isinstance(val, str):
        return {"stringValue": val}
    if isinstance(val, (list, tuple)):
        return {"arrayValue": {"values": [_py_to_fs_value(x) for x in val]}}
    if isinstance(val, dict):
        return {"mapValue": {"fields": {str(k): _py_to_fs_value(v) for k, v in val.items()}}}
    return {"stringValue": str(val)}


def _fs_value_to_py(val: dict[str, Any]) -> Any:
    if not isinstance(val, dict):
        return val
    if "nullValue" in val:
        return None
    if "booleanValue" in val:
        return bool(val["booleanValue"])
    if "integerValue" in val:
        try:
            return int(val["integerValue"])
        except Exception:
            return 0
    if "doubleValue" in val:
        try:
            return float(val["doubleValue"])
        except Exception:
            return 0.0
    if "stringValue" in val:
        return str(val["stringValue"])
    if "timestampValue" in val:
        return str(val["timestampValue"])
    if "arrayValue" in val:
        return [_fs_value_to_py(x) for x in (val["arrayValue"].get("values") or [])]
    if "mapValue" in val:
        return {k: _fs_value_to_py(v) for k, v in (val["mapValue"].get("fields") or {}).items()}
    return None


def _doc_to_py(doc: dict[str, Any]) -> dict[str, Any]:
    fields = doc.get("fields") or {}
    out = {k: _fs_value_to_py(v) for k, v in fields.items()}
    name = doc.get("name", "")
    if name and "_doc_id" not in out:
        out["_doc_id"] = name.rsplit("/", 1)[-1]
    return out


class FirebaseRestClient:
    def __init__(self, base_dir: Path):
        env = cargar_variables_env(base_dir)
        self.project_id = env.get("FIREBASE_PROJECT_ID", "siat-aqp").strip()
        self.api_key = env.get("FIREBASE_API_KEY", "").strip()
        self.auth_domain = env.get("FIREBASE_AUTH_DOMAIN", f"{self.project_id}.firebaseapp.com").strip()
        self.storage_bucket = env.get("FIREBASE_STORAGE_BUCKET", f"{self.project_id}.firebasestorage.app").strip()
        self.messaging_sender_id = env.get("FIREBASE_MESSAGING_SENDER_ID", "").strip()
        self.app_id = env.get("FIREBASE_APP_ID", "").strip()
        self.admin_email = env.get("FIREBASE_ADMIN_EMAIL", "admin@coecayma.gob.pe").strip().lower()
        self.admin_password = env.get("FIREBASE_ADMIN_PASSWORD", "Cayma2026!").strip()

        self._lock = threading.Lock()
        self._id_token: str = ""
        self._refresh_token: str = ""
        self._admin_uid: str = ""
        self._token_expires_at: float = 0.0
        self.connected: bool = False
        self.last_error: str = ""

    @property
    def configured(self) -> bool:
        return bool(self.project_id and self.api_key)

    def public_web_config(self) -> dict[str, str]:
        return {
            "apiKey": self.api_key,
            "authDomain": self.auth_domain,
            "projectId": self.project_id,
            "storageBucket": self.storage_bucket,
            "messagingSenderId": self.messaging_sender_id,
            "appId": self.app_id,
        }

    def _http_json(
        self,
        url: str,
        method: str = "GET",
        payload: dict[str, Any] | None = None,
        bearer_token: str | None = None,
        timeout: float = 10.0,
    ) -> tuple[int, dict[str, Any]]:
        headers = {
            "Accept": "application/json",
            "User-Agent": "SIAT-AQP-Backend/3.0",
        }
        data_bytes = None
        if payload is not None:
            data_bytes = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            headers["Content-Type"] = "application/json; charset=utf-8"
        if bearer_token:
            headers["Authorization"] = f"Bearer {bearer_token}"

        req = urllib.request.Request(url, data=data_bytes, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8")
                return resp.status, (json.loads(raw) if raw else {})
        except urllib.error.HTTPError as e:
            try:
                err_raw = e.read().decode("utf-8")
                err_json = json.loads(err_raw) if err_raw else {"error": str(e)}
            except Exception:
                err_json = {"error": str(e)}
            return e.code, err_json
        except Exception as e:
            return 0, {"error": str(e)}

    def ensure_admin_token(self, force_refresh: bool = False) -> str:
        if not self.configured:
            return ""
        with self._lock:
            now = time.monotonic()
            if not force_refresh and self._id_token and now < self._token_expires_at - 180:
                return self._id_token

            # 1. Intentar refrescar token existente
            if self._refresh_token and not force_refresh:
                status, data = self._http_json(
                    f"https://securetoken.googleapis.com/v1/token?key={urllib.parse.quote(self.api_key)}",
                    method="POST",
                    payload={"grant_type": "refresh_token", "refresh_token": self._refresh_token},
                    timeout=8.0,
                )
                if status == 200 and data.get("id_token"):
                    self._id_token = data["id_token"]
                    self._refresh_token = data.get("refresh_token", self._refresh_token)
                    self._token_expires_at = now + float(data.get("expires_in", 3600))
                    self.connected = True
                    self.last_error = ""
                    return self._id_token

            # 2. Iniciar sesion como administrador del COE en Firebase Auth
            status, data = self._http_json(
                f"https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key={urllib.parse.quote(self.api_key)}",
                method="POST",
                payload={
                    "email": self.admin_email,
                    "password": self.admin_password,
                    "returnSecureToken": True,
                },
                timeout=8.0,
            )
            if status == 200 and data.get("idToken"):
                self._id_token = data["idToken"]
                self._refresh_token = data.get("refreshToken", "")
                self._admin_uid = data.get("localId", "")
                self._token_expires_at = now + float(data.get("expiresIn", 3600))
                self.connected = True
                self.last_error = ""
                return self._id_token

            # 3. Si la cuenta admin aun no existe en Firebase Auth, crearla automaticamente una sola vez
            err_msg = str(((data.get("error") or {}).get("message") if isinstance(data.get("error"), dict) else data.get("error")) or "")
            if status == 400 and any(code in err_msg for code in ("EMAIL_NOT_FOUND", "INVALID_LOGIN_CREDENTIALS")):
                st2, data2 = self._http_json(
                    f"https://identitytoolkit.googleapis.com/v1/accounts:signUp?key={urllib.parse.quote(self.api_key)}",
                    method="POST",
                    payload={
                        "email": self.admin_email,
                        "password": self.admin_password,
                        "returnSecureToken": True,
                    },
                    timeout=8.0,
                )
                if st2 == 200 and data2.get("idToken"):
                    self._id_token = data2["idToken"]
                    self._refresh_token = data2.get("refreshToken", "")
                    self._admin_uid = data2.get("localId", "")
                    self._token_expires_at = now + float(data2.get("expiresIn", 3600))
                    self.connected = True
                    self.last_error = ""
                    return self._id_token
                self.last_error = f"Auth signUp fallo ({st2}): {data2}"
            else:
                self.last_error = f"Auth signIn fallo ({status}): {err_msg or data}"
            self.connected = False
            return ""

    def registrar_o_vincular_usuario_auth(self, email: str, password: str) -> str:
        """Crea o autentica al usuario en Firebase Auth (Email/Password) y devuelve su localId (UID)."""
        if not self.configured or not email or "@" not in email or len(password) < 6:
            return ""
        status, data = self._http_json(
            f"https://identitytoolkit.googleapis.com/v1/accounts:signUp?key={urllib.parse.quote(self.api_key)}",
            method="POST",
            payload={"email": email.strip().lower(), "password": password, "returnSecureToken": True},
            timeout=6.0,
        )
        if status == 200 and data.get("localId"):
            return str(data["localId"])
        # Si ya existe, intentar signIn para recuperar su UID
        st2, data2 = self._http_json(
            f"https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key={urllib.parse.quote(self.api_key)}",
            method="POST",
            payload={"email": email.strip().lower(), "password": password, "returnSecureToken": True},
            timeout=6.0,
        )
        if st2 == 200 and data2.get("localId"):
            return str(data2["localId"])
        return ""

    def _doc_path(self, collection: str, doc_id: str) -> str:
        safe_id = _slug_doc_id(doc_id)
        return f"projects/{self.project_id}/databases/(default)/documents/{collection}/{safe_id}"

    def upsert_doc(self, collection: str, doc_id: str, data: dict[str, Any]) -> bool:
        token = self.ensure_admin_token()
        if not token:
            return False
        safe_id = _slug_doc_id(doc_id)
        url = (
            f"https://firestore.googleapis.com/v1/projects/{self.project_id}"
            f"/databases/(default)/documents/{collection}/{urllib.parse.quote(safe_id, safe='')}"
        )
        payload = {"fields": {str(k): _py_to_fs_value(v) for k, v in data.items()}}
        status, resp = self._http_json(url, method="PATCH", payload=payload, bearer_token=token, timeout=10.0)
        if status == 401:
            token = self.ensure_admin_token(force_refresh=True)
            if token:
                status, resp = self._http_json(url, method="PATCH", payload=payload, bearer_token=token, timeout=10.0)
        if status in (200, 201):
            self.connected = True
            return True
        self.last_error = f"upsert {collection}/{safe_id} ({status}): {resp}"
        return False

    def batch_upsert(self, collection: str, docs_by_id: dict[str, dict[str, Any]], chunk_size: int = 45) -> int:
        token = self.ensure_admin_token()
        if not token or not docs_by_id:
            return 0
        url = f"https://firestore.googleapis.com/v1/projects/{self.project_id}/databases/(default)/documents:commit"
        items = list(docs_by_id.items())
        guardados = 0
        for i in range(0, len(items), chunk_size):
            lote = items[i : i + chunk_size]
            writes = []
            for doc_id, data in lote:
                writes.append({
                    "update": {
                        "name": self._doc_path(collection, doc_id),
                        "fields": {str(k): _py_to_fs_value(v) for k, v in data.items()},
                    }
                })
            status, resp = self._http_json(
                url,
                method="POST",
                payload={"writes": writes},
                bearer_token=token,
                timeout=18.0,
            )
            if status == 401:
                token = self.ensure_admin_token(force_refresh=True)
                if token:
                    status, resp = self._http_json(
                        url,
                        method="POST",
                        payload={"writes": writes},
                        bearer_token=token,
                        timeout=18.0,
                    )
            if status == 200:
                guardados += len(lote)
                self.connected = True
            else:
                self.last_error = f"batch_upsert {collection} ({status}): {resp}"
        return guardados

    def list_collection(self, collection: str, page_size: int = 300, max_pages: int = 5) -> list[dict[str, Any]]:
        token = self.ensure_admin_token()
        if not token:
            return []
        resultados: list[dict[str, Any]] = []
        next_token = ""
        for _ in range(max_pages):
            params = {"pageSize": str(page_size)}
            if next_token:
                params["pageToken"] = next_token
            qs = urllib.parse.urlencode(params)
            url = (
                f"https://firestore.googleapis.com/v1/projects/{self.project_id}"
                f"/databases/(default)/documents/{collection}?{qs}"
            )
            status, data = self._http_json(url, method="GET", bearer_token=token, timeout=12.0)
            if status == 401:
                token = self.ensure_admin_token(force_refresh=True)
                if token:
                    status, data = self._http_json(url, method="GET", bearer_token=token, timeout=12.0)
            if status != 200:
                break
            for doc in data.get("documents") or []:
                resultados.append(_doc_to_py(doc))
            next_token = data.get("nextPageToken") or ""
            if not next_token:
                break
        return resultados

    def add_chat_message(self, alerta_id: str, msg_obj: dict[str, Any]) -> bool:
        safe_alert = _slug_doc_id(alerta_id)
        msg_id = _slug_doc_id(msg_obj.get("mensaje_id") or f"msg_{int(time.time() * 1000)}")
        return self.upsert_doc(f"chats_sos/{safe_alert}/mensajes", msg_id, msg_obj)

    def list_chat_messages(self, alerta_id: str) -> list[dict[str, Any]]:
        safe_alert = _slug_doc_id(alerta_id)
        msgs = self.list_collection(f"chats_sos/{safe_alert}/mensajes", page_size=100, max_pages=2)
        msgs.sort(key=lambda m: str(m.get("timestamp") or ""))
        return msgs

    def log_audit_async(self, evento: str, ip: str, detalle: str, nivel: str = "INFO") -> None:
        if not self.configured:
            return
        doc_id = f"{int(time.time() * 1000)}_{_slug_doc_id(evento)[:28]}"
        payload = {
            "evento": evento,
            "ip": ip,
            "nivel": nivel,
            "detalle": detalle[:400],
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        threading.Thread(
            target=self.upsert_doc,
            args=("auditoria_seguridad", doc_id, payload),
            daemon=True,
        ).start()
