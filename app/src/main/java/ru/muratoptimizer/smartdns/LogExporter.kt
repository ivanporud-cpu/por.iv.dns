package ru.muratoptimizer.smartdns

import android.content.ContentValues
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.Environment
import android.provider.MediaStore
import androidx.core.content.FileProvider
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

data class ExportResult(
    val ok: Boolean,
    val fileName: String,
    val displayPath: String = "",
    val shareFile: File? = null,
    val sizeBytes: Int = 0,
    val error: String = ""
)

object LogExporter {


    fun anonymizeReport(raw: String): String {
        var out = raw
        out = out.replace(Regex("""(Wi-Fi[:\s]+["«]?)([^"»\n,·|]+)"""), "$1[скрыто]")
        out = out.replace(Regex("""(SSID[=:\s]+)([^\s,\n|;]+)""", RegexOption.IGNORE_CASE), "$1[скрыто]")
        out = out.replace(Regex("""(привязан:\s*)([^\n]+)"""), "$1[скрыто]")
        out = out.replace(Regex("""[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"""), "[uuid-скрыт]")
        out = out.replace(Regex("""\b(com|ru|org|net|io|me)\.[a-zA-Z0-9_]+(\.[a-zA-Z0-9_]+)+\b""")) { m ->
            if (m.value.startsWith("ru.muratoptimizer.")) m.value else "[app-скрыто]"
        }
        return "[ОБЕЗЛИЧЕННЫЙ ЛОГ: Wi-Fi, UUID и список приложений скрыты]\n\n$out"
    }

    fun makeFileName(prefix: String): String {
        val stamp = SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(Date())
        return "${prefix}_$stamp.txt"
    }

    fun saveTextReport(context: Context, prefix: String, content: String): ExportResult {
        val fileName = makeFileName(prefix)
        val bytes = content.toByteArray(Charsets.UTF_8)

        // 1) Всегда сохраняем копию в cacheDir/exports для мгновенного «Поделиться» через FileProvider
        val shareCopy = try {
            val expDir = File(context.cacheDir, "exports")
            if (!expDir.exists()) expDir.mkdirs()
            // Чистим старые временные файлы, оставляя не более 6
            expDir.listFiles()?.sortedByDescending { it.lastModified() }?.drop(5)?.forEach {
                try { it.delete() } catch (_: Exception) {}
            }
            val f = File(expDir, fileName)
            f.writeBytes(bytes)
            f
        } catch (_: Exception) {
            null
        }

        // 2) Android 10+ (API 29+): сохраняем прямо в публичную папку Downloads/SmartDNS/ без разрешений!
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            try {
                val resolver = context.contentResolver
                val values = ContentValues().apply {
                    put(MediaStore.Downloads.DISPLAY_NAME, fileName)
                    put(MediaStore.Downloads.MIME_TYPE, "text/plain")
                    put(MediaStore.Downloads.RELATIVE_PATH, "${Environment.DIRECTORY_DOWNLOADS}/PorivNet")
                    put(MediaStore.Downloads.IS_PENDING, 1)
                }
                val uri = resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values)
                if (uri != null) {
                    resolver.openOutputStream(uri)?.use { out ->
                        out.write(bytes)
                        out.flush()
                    }
                    values.clear()
                    values.put(MediaStore.Downloads.IS_PENDING, 0)
                    resolver.update(uri, values, null, null)
                    DiagLogger.i("EXPORT", "Сохранён файл Download/PorivNet/$fileName (${bytes.size} Б)")
                    return ExportResult(
                        ok = true,
                        fileName = fileName,
                        displayPath = "Загрузки/PorivNet/$fileName",
                        shareFile = shareCopy,
                        sizeBytes = bytes.size
                    )
                }
            } catch (exc: Exception) {
                DiagLogger.w("EXPORT", "MediaStore.Downloads недоступен (${exc.message}), пробую резервную папку")
            }
        }

        // 3) Android 7–9 или прошивки ТВ без MediaStore.Downloads: пробуем внешнюю папку Downloads / app external dir
        try {
            @Suppress("DEPRECATION")
            val pubDownloads = File(Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS), "PorivNet")
            if ((pubDownloads.exists() || pubDownloads.mkdirs()) && pubDownloads.canWrite()) {
                val outFile = File(pubDownloads, fileName)
                outFile.writeBytes(bytes)
                DiagLogger.i("EXPORT", "Сохранён файл ${outFile.absolutePath} (${bytes.size} Б)")
                return ExportResult(
                    ok = true,
                    fileName = fileName,
                    displayPath = outFile.absolutePath,
                    shareFile = shareCopy ?: outFile,
                    sizeBytes = bytes.size
                )
            }
        } catch (_: Exception) {
        }

        return try {
            val extDir = context.getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS)
                ?: File(context.filesDir, "exports")
            if (!extDir.exists()) extDir.mkdirs()
            val outFile = File(extDir, fileName)
            outFile.writeBytes(bytes)
            DiagLogger.i("EXPORT", "Сохранён файл ${outFile.absolutePath} (${bytes.size} Б)")
            ExportResult(
                ok = true,
                fileName = fileName,
                displayPath = outFile.absolutePath,
                shareFile = shareCopy ?: outFile,
                sizeBytes = bytes.size
            )
        } catch (exc: Exception) {
            DiagLogger.e("EXPORT", "Ошибка сохранения $fileName: ${exc.message}")
            ExportResult(
                ok = false,
                fileName = fileName,
                error = exc.message ?: exc.javaClass.simpleName
            )
        }
    }

    fun shareFile(context: Context, file: File, chooserTitle: String): Boolean {
        return try {
            val uri = FileProvider.getUriForFile(context, "${context.packageName}.fileprovider", file)
            val intent = Intent(Intent.ACTION_SEND).apply {
                type = "text/plain"
                putExtra(Intent.EXTRA_STREAM, uri)
                putExtra(Intent.EXTRA_SUBJECT, file.name)
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            }
            context.startActivity(Intent.createChooser(intent, chooserTitle))
            true
        } catch (exc: Exception) {
            DiagLogger.w("EXPORT", "Не удалось открыть системное меню «Поделиться»: ${exc.message}")
            false
        }
    }
}
