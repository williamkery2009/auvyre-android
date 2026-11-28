package app.podium

import android.content.Context
import org.mozilla.javascript.*
import kotlinx.serialization.json.*
import java.net.URL
import javax.net.ssl.HttpsURLConnection

internal class MornyeRuntime(
    private val android: Context,
    private val pkg: MornyePackages.Package
) {
    private val manifest = pkg.manifest
    private val name = manifest.getValue("name").jsonPrimitive.content
    private val permissions = manifest["permissions"] as? JsonObject ?: JsonObject(emptyMap())
    private val domains = (permissions["network"] as? JsonArray)?.map { it.jsonPrimitive.content.lowercase() }.orEmpty()
    private val prefs = android.getSharedPreferences("mornye." + name, Context.MODE_PRIVATE)
    private val factory = object : ContextFactory() {
        private val deadline = ThreadLocal<Long>()
        override fun makeContext(): org.mozilla.javascript.Context {
            return super.makeContext().apply {
                optimizationLevel = -1
                languageVersion = org.mozilla.javascript.Context.VERSION_ES6
                instructionObserverThreshold = 10000
                setClassShutter { false }
                deadline.set(System.nanoTime() + 20_000_000_000L)
            }
        }
        override fun observeInstructionCount(cx: org.mozilla.javascript.Context, count: Int) {
            check(System.nanoTime() < (deadline.get() ?: 0L)) { "Extension timed out" }
        }
    }
    private fun allowed(url: URL): Boolean {
        val host = url.host.lowercase()
        return url.protocol == "https" && url.userInfo == null && (url.port == -1 || url.port == 443) &&
            domains.any { it == host || (it.startsWith("*.") && host.endsWith(it.substring(1))) }
    }
    private fun request(args: JsonArray): JsonObject {
        val method = args[0].jsonPrimitive.content
        require(method in listOf("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD"))
        val url = URL(args[1].jsonPrimitive.content)
        require(allowed(url)) { "Network permission denied" }
        val conn = url.openConnection() as HttpsURLConnection
        try {
            conn.instanceFollowRedirects = false
            conn.connectTimeout = 5000
            conn.readTimeout = 5000
            conn.requestMethod = method
            (args.getOrNull(3) as? JsonObject)?.forEach { (key, value) ->
                require(key.lowercase() !in listOf("host", "connection", "content-length"))
                conn.setRequestProperty(key, value.jsonPrimitive.content)
            }
            if (method in listOf("POST", "PUT", "PATCH")) {
                conn.doOutput = true
                val body = args.getOrNull(2) ?: JsonNull
                val bytes = (if (body is JsonPrimitive && body.isString) body.content else body.toString()).encodeToByteArray()
                require(bytes.size <= 2_000_000)
                conn.outputStream.use { it.write(bytes) }
            }
            val status = conn.responseCode
            val stream = if (status >= 400) conn.errorStream else conn.inputStream
            val body = stream?.use {
                val out = java.io.ByteArrayOutputStream()
                val buffer = ByteArray(8192)
                while (true) {
                    val n = it.read(buffer)
                    if (n < 0) break
                    require(out.size() + n <= 4_000_000)
                    out.write(buffer, 0, n)
                }
                out.toString("UTF-8")
            }.orEmpty()
            return buildJsonObject {
                put("ok", status in 200..299)
                put("statusCode", status)
                put("status", status)
                put("body", body)
                put("headers", buildJsonObject {
                    conn.headerFields.forEach { (k,v) -> if (k != null) put(k, v.joinToString(", ")) }
                })
            }
        } finally { conn.disconnect() }
    }
    fun setSettings(settings: JsonObject) {
        require(settings.toString().length <= 65536)
        prefs.edit().putString("settings", settings.toString()).apply()
    }
    @Synchronized fun call(function: String, args: JsonArray = JsonArray(emptyList())): JsonElement {
        require(function.matches(Regex("[a-zA-Z][a-zA-Z0-9]*")))
        return factory.call { cx ->
            val scope = cx.initSafeStandardObjects()
            val host = object : BaseFunction() {
                override fun call(c: org.mozilla.javascript.Context, s: Scriptable, self: Scriptable, argv: Array<out Any>): Any {
                    val op = org.mozilla.javascript.Context.toString(argv[0])
                    val data = Json.parseToJsonElement(org.mozilla.javascript.Context.toString(argv[1])).jsonArray
                    val result = when (op) {
                        "http" -> request(data)
                        "get", "set", "remove" -> {
                            require(permissions["storage"]?.jsonPrimitive?.booleanOrNull == true)
                            val key = "data." + data[0].jsonPrimitive.content
                            require(key.length <= 256)
                            when (op) {
                                "get" -> prefs.getString(key, null)?.let { Json.parseToJsonElement(it) } ?: JsonNull
                                "set" -> {
                                    val value = data[1].toString()
                                    require(value.length <= 65536)
                                    require(prefs.all.size < 512 || prefs.contains(key))
                                    prefs.edit().putString(key, value).apply()
                                    JsonNull
                                }
                                else -> { prefs.edit().remove(key).apply(); JsonNull }
                            }
                        }
                        else -> error("Unsupported host operation")
                    }
                    return result.toString()
                }
            }
            ScriptableObject.putProperty(scope, "__host", host)
            cx.evaluateString(scope, """
                var __extension = null;
                function registerExtension(e) { if (__extension || !e) throw Error('Invalid registration'); __extension=e; }
                function bridge(op,args) { return JSON.parse(__host(op,JSON.stringify(args))); }
                var storage = {get:function(k){return bridge('get',[k]);},set:function(k,v){bridge('set',[k,v]);},remove:function(k){bridge('remove',[k]);}};
                var http = {get:function(u,h){return bridge('http',['GET',u,null,h||{}]);},post:function(u,b,h){return bridge('http',['POST',u,b,h||{}]);}};
                var log = {debug:function(){},info:function(){},warn:function(){},error:function(){}};
                var console=log;
            """.trimIndent(), "host", 1, null)
            val settings = prefs.getString("settings", "{}") ?: "{}"
            cx.evaluateString(scope, "var settings=JSON.parse(" + JsonPrimitive(settings).toString() + ");", "settings", 1, null)
            cx.evaluateString(scope, pkg.script, "extension", 1, null)
            val registered = ScriptableObject.getProperty(scope, "__extension") as? Scriptable ?: error("No registerExtension call")
            fun invoke(key: String, input: Array<Any>): Any? {
                val f = ScriptableObject.getProperty(registered, key) as? org.mozilla.javascript.Function ?: error("Unsupported extension callback: " + key)
                return f.call(cx, scope, registered, input)
            }
            val config = ScriptableObject.getProperty(scope, "settings")
            invoke("initialize", arrayOf(config))
            val jsArgs = cx.evaluateString(scope, "JSON.parse(" + JsonPrimitive(args.toString()).toString() + ")", "args", 1, null) as NativeArray
            val result = invoke(function, Array<Any>(jsArgs.length.toInt()) { jsArgs.get(it, jsArgs) })
            ScriptableObject.putProperty(scope, "__result", result)
            val encoded = cx.evaluateString(scope, "JSON.stringify(__result)", "result", 1, null)
            if (encoded == Undefined.instance) JsonNull else Json.parseToJsonElement(org.mozilla.javascript.Context.toString(encoded))
        }
    }
}
