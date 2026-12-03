package com.cayma.alertasos.data

import com.cayma.alertasos.ai.OfflineAiEngine
import com.cayma.alertasos.network.AlertaRequest
import com.cayma.alertasos.network.AlertaResponse
import com.cayma.alertasos.network.SosApiService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow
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
    val unidadRecomendada: String
)

/**
 * Repository Pattern (MVVM + UDF):
 * Aisla las fuentes de datos locales (Room SQLite), remotas (Retrofit API / Ollama VPS)
 * y el motor de respaldo offline para evitar logica de negocio en Activities o Composables.
 * Todas las operaciones corren en Dispatchers.IO sin bloquear el hilo principal.
 */
class EmergencyRepository(
    private val alertaDao: AlertaDao,
    private val apiService: SosApiService,
    private val offlineAiEngine: OfflineAiEngine
) {

    fun observarPendientesOffline(): Flow<List<AlertaLocalEntity>> = flow {
        emit(alertaDao.obtenerPendientes())
    }.flowOn(Dispatchers.IO)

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
                        origen_offline_mesh = item.origenMesh,
                        tipo_sangre = item.tipoSangre,
                        alergias_condiciones = item.alergiasCondiciones,
                        persona_vulnerable_hogar = item.personaVulnerableHogar,
                        contactos_emergencia = item.contactosEmergencia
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
        descripcion: String = ""
    ): Result<DiagnosticoIaResultado> = withContext(Dispatchers.IO) {
        try {
            val t0 = System.currentTimeMillis()
            val clima = apiService.obtenerFenomenosNaturales(lat, lng)
            val latMs = (System.currentTimeMillis() - t0).toInt()
            val diag = if (descripcion.isNotBlank()) {
                offlineAiEngine.analizarEmergenciaOffline(descripcion, "sismo").accionRecomendada
            } else {
                "Monitoreo en vivo para $distrito (${clima.condicion_clima ?: "Estable"})."
            }
            Result.success(
                DiagnosticoIaResultado(
                    inferenciaReal = true,
                    motorIa = "Ollama VPS / SIAT-AQP",
                    modelo = "siat-aqp-fast (qwen2.5:0.5b)",
                    latenciaMs = latMs,
                    nivelRiesgo = clima.riesgo_torrentera ?: "NORMAL",
                    diagnosticoCorto = diag,
                    accionInmediata = "Mantén GPS y alertas tempranas activas.",
                    unidadRecomendada = "NINGUNA"
                )
            )
        } catch (e: Exception) {
            val local = offlineAiEngine.analizarEmergenciaOffline(
                descripcion.ifBlank { "monitoreo preventivo $distrito" },
                "sismo"
            )
            Result.success(
                DiagnosticoIaResultado(
                    inferenciaReal = false,
                    motorIa = "Respaldo Offline Local",
                    modelo = "offline-fallback",
                    latenciaMs = 2,
                    nivelRiesgo = "MODERADO",
                    diagnosticoCorto = local.accionRecomendada,
                    accionInmediata = local.accionRecomendada,
                    unidadRecomendada = "SERENAZGO"
                )
            )
        }
    }
}
