package app.podium

import java.io.ByteArrayInputStream
import java.security.MessageDigest
import java.util.zip.ZipInputStream
import kotlinx.serialization.json.*

/** Package inspection only. Never executes downloaded code. */
internal object MornyePackages {
    const val REGISTRY = "https://raw.githubusercontent.com/mornyeapp/Mornye-Extension/main/registry.json"
    private const val LIMIT = 8 * 1024 * 1024
    data class Entry(val id: String, val version: String, val url: String, val sha256: String)
    data class Package(val manifest: JsonObject, val script: String)
    private fun JsonObject.string(key: String): String = getValue(key).jsonPrimitive.content
    fun registry(raw: String): List<Entry> {
        require(raw.length <= LIMIT)
        return Json.parseToJsonElement(raw).jsonObject.getValue("extensions").jsonArray.map {
            val obj = it.jsonObject
            Entry(obj.string("id"), obj.string("version"), obj.string("download_url"), obj.string("sha256")).also { e ->
                require(e.url.startsWith("https://"))
                require(e.sha256.matches(Regex("[a-fA-F0-9]{64}")))
            }
        }
    }
    fun inspect(bytes: ByteArray, expectedSha256: String): Package {
        require(bytes.size <= LIMIT)
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it.toInt() and 255) }
        require(digest.equals(expectedSha256, ignoreCase = true)) { "Extension checksum mismatch" }
        val files = mutableMapOf<String, ByteArray>()
        val names = mutableSetOf<String>()
        var total = 0
        ZipInputStream(ByteArrayInputStream(bytes)).use { zip ->
            while (true) {
                val entry = zip.nextEntry ?: break
                val name = entry.name
                require(!name.startsWith("/") && !name.contains('\\') && name.split('/').none { it == ".." })
                require(names.add(name) && names.size <= 256)
                val out = java.io.ByteArrayOutputStream()
                val buffer = ByteArray(8192)
                while (true) {
                    val count = zip.read(buffer)
                    if (count < 0) break
                    total += count
                    require(total <= LIMIT) { "Extension exceeds unpacked size limit" }
                    if (name == "manifest.json" || name == "index.js") out.write(buffer, 0, count)
                }
                if (name == "manifest.json" || name == "index.js") files[name] = out.toByteArray()
                zip.closeEntry()
            }
        }
        val manifest = Json.parseToJsonElement(files.getValue("manifest.json").decodeToString()).jsonObject
        require(manifest.string("name").matches(Regex("[a-zA-Z0-9][a-zA-Z0-9._-]*")))
        require(manifest["runtime"]?.jsonPrimitive?.content != "python")
        val script = files.getValue("index.js").decodeToString()
        require(script.isNotBlank())
        return Package(manifest, script)
    }
}
