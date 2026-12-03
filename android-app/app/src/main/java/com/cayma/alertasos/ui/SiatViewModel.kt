package com.cayma.alertasos.ui

import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import com.cayma.alertasos.data.AlertaLocalEntity
import com.cayma.alertasos.data.DiagnosticoIaResultado
import com.cayma.alertasos.data.EmergencyRepository
import com.cayma.alertasos.network.AlertaRequest
import com.cayma.alertasos.sensors.EstadoRiesgoSensor
import com.cayma.alertasos.sensors.SensoresRiesgoManager
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

/**
 * Estado inmutable unico (Unidirectional Data Flow — UDF) observado por los Composables Material 3.
 * Cubre explicitamente estados de carga (isLoading), vacio (isEmpty), error (errorMessage) y exito.
 */
data class SiatUiState(
    val isLoading: Boolean = false,
    val isEmpty: Boolean = true,
    val errorMessage: String? = null,
    val successMessage: String? = null,
    val diagnosticoIa: DiagnosticoIaResultado? = null,
    val alertasPendientesRoom: Int = 0,
    val riesgoSensor: EstadoRiesgoSensor = EstadoRiesgoSensor()
)

/**
 * ViewModel principal de SIAT-AQP (Arquitectura MVVM + UDF):
 * - Gestiona estado reactivo con StateFlow.
 * - Ejecuta operaciones asincronas en viewModelScope.
 * - Aisla las fuentes de datos mediante EmergencyRepository (Room + Retrofit + Ollama IA).
 */
class SiatViewModel(
    private val repository: EmergencyRepository,
    private val sensoresManager: SensoresRiesgoManager
) : ViewModel() {

    private val _uiState = MutableStateFlow(SiatUiState())
    val uiState: StateFlow<SiatUiState> = _uiState.asStateFlow()

    init {
        viewModelScope.launch {
            sensoresManager.estadoRiesgo.collect { sensorState ->
                _uiState.update { it.copy(riesgoSensor = sensorState) }
            }
        }
        refrescarColaOffline()
    }

    fun refrescarColaOffline() {
        viewModelScope.launch {
            val count = repository.obtenerPendientesCount()
            _uiState.update {
                it.copy(
                    alertasPendientesRoom = count,
                    isEmpty = count == 0 && it.diagnosticoIa == null
                )
            }
        }
    }

    fun evaluarRiesgoConIa(lat: Double, lng: Double, distrito: String, descripcion: String = "") {
        viewModelScope.launch {
            _uiState.update { it.copy(isLoading = true, errorMessage = null) }
            val result = repository.evaluarRiesgoInterno(lat, lng, distrito, descripcion)
            result.onSuccess { diag ->
                _uiState.update {
                    it.copy(
                        isLoading = false,
                        isEmpty = false,
                        diagnosticoIa = diag,
                        errorMessage = null
                    )
                }
            }.onFailure { err ->
                _uiState.update {
                    it.copy(
                        isLoading = false,
                        errorMessage = err.message ?: "Error al evaluar riesgo con IA"
                    )
                }
            }
        }
    }

    fun enviarAlertaSos(request: AlertaRequest, respaldoRoom: AlertaLocalEntity) {
        viewModelScope.launch {
            _uiState.update { it.copy(isLoading = true, errorMessage = null, successMessage = null) }
            val result = repository.enviarAlertaConRespaldoRoom(request, respaldoRoom)
            val pendientes = repository.obtenerPendientesCount()
            result.onSuccess { resp ->
                _uiState.update {
                    it.copy(
                        isLoading = false,
                        isEmpty = false,
                        alertasPendientesRoom = pendientes,
                        successMessage = "SOS #${resp.alerta_id.take(8)} enviado al COE"
                    )
                }
            }.onFailure {
                _uiState.update {
                    it.copy(
                        isLoading = false,
                        isEmpty = false,
                        alertasPendientesRoom = pendientes,
                        errorMessage = "Sin red: alerta guardada en Room para sincronización automática."
                    )
                }
            }
        }
    }

    fun sincronizarPendientesRoom() {
        viewModelScope.launch {
            _uiState.update { it.copy(isLoading = true) }
            val enviadas = repository.sincronizarAlertasPendientes()
            val restantes = repository.obtenerPendientesCount()
            _uiState.update {
                it.copy(
                    isLoading = false,
                    alertasPendientesRoom = restantes,
                    successMessage = if (enviadas > 0) "$enviadas alerta(s) sincronizadas con el COE" else it.successMessage
                )
            }
        }
    }

    fun limpiarMensajes() {
        _uiState.update { it.copy(errorMessage = null, successMessage = null) }
    }

    class Factory(
        private val repository: EmergencyRepository,
        private val sensoresManager: SensoresRiesgoManager
    ) : ViewModelProvider.Factory {
        @Suppress("UNCHECKED_CAST")
        override fun <T : ViewModel> create(modelClass: Class<T>): T {
            return SiatViewModel(repository, sensoresManager) as T
        }
    }
}
