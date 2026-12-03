package com.cayma.alertasos.data

import com.cayma.alertasos.ai.OfflineAiEngine
import com.cayma.alertasos.network.AlertaRequest
import com.cayma.alertasos.network.AlertaResponse
import com.cayma.alertasos.network.EvaluarRiesgoIaRequest
import com.cayma.alertasos.network.SosApiService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.withContext

/**
 * Resultado estructurado de la evaluacion interna de IA (Ollama en VPS con respaldo local offline).
 */
data class DiagnosticoIaResultado(
    val inferenciaReal: Boolean,
    val motorIa: String,
    val modelo: String,
    val latenciaMs: Int,
    val nivelRiesgo: String,
    val diagnosticoCorto: String,
    val accionInmediata: String,
    val unidadRecomendada: String,
    val errorIa: String? = null
)

/**
 * Repository Pattern (MVVM + UDF):
 * Aisla las fuentes de datos locales (Room SQLite con Flow reactivo), remotas (Retrofit API / Ollama VPS)
 * y el motor de respaldo offline para evitar logica de negocio en Activities o Composables.
 * Todas las operaciones corren en Dispatchers.IO sin bloquear el hilo principal.
 */
class EmergencyRepository(
    private val alertaDao: AlertaDao,
    private val apiService: SosApiService,
    private val offlineAiEngine: OfflineAiEngine
) {

    fun observarPendientesOffline(): Flow<List<AlertaLocalEntity>> =
        alertaDao.observarPendientesFlow().flowOn(Dispatchers.IO)

    suspend fun obtenerPendientesCount(): Int = withContext(Dispatchers.IO) {
        alertaDao.obtenerPendientes().size
    }

    suspend fun guardarAlertaOffline(alerta: AlertaLocalEntity) = withContext(Dispatchers.IO) {
        alertaDao.insertarAlerta(alerta)
    }

    suspend fun enviarAlertaConRespaldoRoom(
        request: AlertaRequest,
        alertaLocalRespaldo: AlertaLocalEntity
    ): Result<AlertaResponse> = withContext(Dispatchers.IO) {
        try {
            val resp = apiService.enviarAlerta(request)
            Result.success(resp)
        } catch (e: Exception) {
            // Persistencia garantizada ante cortes de red: guardar en Room para reenvio automatico
            alertaDao.insertarAlerta(alertaLocalRespaldo)
            Result.failure(e)
        }
    }

    suspend fun sincronizarAlertasPendientes(): Int = withContext(Dispatchers.IO) {
        val pendientes = alertaDao.obtenerPendientes()
        var enviadas = 0
        for (item in pendientes) {
            try {
                apiService.enviarAlerta(
                    AlertaRequest(
                        usuario_id = item.usuarioId,
                        nombre_usuario = item.nombreUsuario,
                        distrito = item.distrito,
                        sector_referencia = item.sectorReferencia,
                        latitud = item.latitud,
                        longitud = item.longitud,
                        tipo = item.tipo,
                        descripcion = item.descripcion,
                        nivel_bateria = item.nivelBateria,
                        origen_offline_mesh = true,
                        tipo_sangre = item.tipoSangre,
                        alergias_condiciones = item.alergiasCondiciones,
                        persona_vulnerable_hogar = item.personaVulnerableHogar,
                        contactos_emergencia = item.contactosEmergencia,
                        foto_base64 = item.fotoBase64,
                        audio_transcripcion = item.audioTranscripcion
                    )
                )
                alertaDao.marcarSincronizada(item.id)
                enviadas++
            } catch (_: Exception) {
                // Mantiene en cola Room sin colgar ni crashear
            }
        }
        enviadas
    }

    suspend fun evaluarRiesgoInterno(
        lat: Double,
        lng: Double,
        distrito: String,
        personaVulnerable: String = "Ninguna",
        descripcion: String = ""
    ): Result<DiagnosticoIaResultado> = withContext(Dispatchers.IO) {
        try {
            val resp = apiService.evaluarRiesgoIa(
                EvaluarRiesgoIaRequest(
                    latitud = lat,
                    longitud = lng,
                    distrito = distrito,
                    persona_vulnerable_hogar = personaVulnerable
                )
            )
            Result.success(
                DiagnosticoIaResultado(
                    inferenciaReal = resp.inferencia_real,
                    motorIa = resp.motor_ia,
                    modelo = resp.modelo ?: "qwen2.5:0.5b",
                    latenciaMs = resp.latencia_ms,
                    nivelRiesgo = resp.nivel_riesgo,
                    diagnosticoCorto = resp.diagnostico_corto.ifBlank {
                        "Evaluación ambiental en vivo para $distrito."
                    },
                    accionInmediata = resp.accion_inmediata.ifBlank {
                        "Mantén tu GPS y alertas tempranas encendidas."
                    },
                    unidadRecomendada = resp.unidad_recomendada,
                    errorIa = resp.error_ia
                )
            )
        } catch (e: Exception) {
            val local = offlineAiEngine.clasificarReporteSinInternet(
                descripcion.ifBlank { "monitoreo preventivo $distrito" },
                "sismo"
            )
            Result.success(
                DiagnosticoIaResultado(
                    inferenciaReal = false,
                    motorIa = "Respaldo Offline Local (${local.motorUsado})",
                    modelo = "offline-fallback",
                    latenciaMs = 2,
                    nivelRiesgo = "SIN RED",
                    diagnosticoCorto = "Sin conexión con servidor IA en $distrito. Clasificador local activo (${local.tipoClasificado}).",
                    accionInmediata = "Mantén Bluetooth/GPS activos; se reintentará al recuperar señal.",
                    unidadRecomendada = "SERENAZGO",
                    errorIa = e.localizedMessage ?: "Error de red al consultar IA"
                )
            )
        }
    }
}
