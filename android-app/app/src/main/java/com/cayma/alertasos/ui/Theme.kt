package com.cayma.alertasos.ui

import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

// Paleta Material Design 3 personalizada y de alto contraste para SIAT-AQP Emergencias
val FondoHielo = Color(0xFFF3F4F6)
val SuperficieBlanca = Color(0xFFFFFFFF)
val CelesteSuave = Color(0xFFF1F5F9)
val CelesteMedio = Color(0xFFE2E8F0)
val AzulPrincipal = Color(0xFF1F2937)
val AzulOscuroTexto = Color(0xFF111827)
val GrisTextoSecundario = Color(0xFF4B5563)
val RojoInfrarrojo = Color(0xFFDC2626)
val RojoFondoSuave = Color(0xFFFEF2F2)
val VerdeAyuda = Color(0xFF0F766E)
val VerdeFondoSuave = Color(0xFFF0FDFA)
val NaranjaAlerta = Color(0xFFD97706)

private val ArequipaNeutralColorScheme = lightColorScheme(
    primary = AzulPrincipal,
    onPrimary = Color.White,
    primaryContainer = CelesteSuave,
    onPrimaryContainer = AzulOscuroTexto,
    secondary = VerdeAyuda,
    onSecondary = Color.White,
    secondaryContainer = VerdeFondoSuave,
    onSecondaryContainer = VerdeAyuda,
    tertiary = NaranjaAlerta,
    onTertiary = Color.White,
    background = FondoHielo,
    onBackground = AzulOscuroTexto,
    surface = SuperficieBlanca,
    onSurface = AzulOscuroTexto,
    surfaceVariant = CelesteSuave,
    onSurfaceVariant = GrisTextoSecundario,
    error = RojoInfrarrojo,
    onError = Color.White,
    errorContainer = RojoFondoSuave,
    onErrorContainer = RojoInfrarrojo
)

private val ArequipaDarkColorScheme = darkColorScheme(
    primary = Color(0xFFE5C467),
    onPrimary = Color(0xFF111827),
    secondary = Color(0xFF2DD4BF),
    onSecondary = Color(0xFF042F2E),
    background = Color(0xFF0D1015),
    onBackground = Color(0xFFF9FAFB),
    surface = Color(0xFF151B24),
    onSurface = Color(0xFFF3F4F6),
    surfaceVariant = Color(0xFF1F2937),
    onSurfaceVariant = Color(0xFFCBD5E1),
    error = Color(0xFFF87171),
    onError = Color(0xFF450A0A)
)

val SiatTypography = Typography(
    titleLarge = TextStyle(fontWeight = FontWeight.Bold, fontSize = 20.sp, lineHeight = 26.sp),
    titleMedium = TextStyle(fontWeight = FontWeight.SemiBold, fontSize = 16.sp, lineHeight = 22.sp),
    bodyMedium = TextStyle(fontWeight = FontWeight.Normal, fontSize = 14.sp, lineHeight = 20.sp),
    bodySmall = TextStyle(fontWeight = FontWeight.Normal, fontSize = 12.sp, lineHeight = 16.sp),
    labelMedium = TextStyle(fontWeight = FontWeight.SemiBold, fontSize = 12.sp, lineHeight = 16.sp),
    labelSmall = TextStyle(fontWeight = FontWeight.Bold, fontSize = 11.sp, lineHeight = 14.sp)
)

val SiatShapes = Shapes(
    small = RoundedCornerShape(10.dp),
    medium = RoundedCornerShape(16.dp),
    large = RoundedCornerShape(22.dp)
)

@Composable
fun AlertaArequipaTheme(
    darkTheme: Boolean = false,
    content: @Composable () -> Unit
) {
    MaterialTheme(
        colorScheme = if (darkTheme) ArequipaDarkColorScheme else ArequipaNeutralColorScheme,
        typography = SiatTypography,
        shapes = SiatShapes,
        content = content
    )
}
